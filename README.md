# Rixate Share: browser code

[Rixate Share](https://rixate.com/share) sends files up to 10 GB, passwords and short texts with a
link that works once. Everything is encrypted in your browser before it is uploaded, and the key
stays in the part of the link after `#`, which browsers do not send to the server.

This repository holds the code that does that encryption, so you can read it instead of taking our
word for it. The browser code is public; the server code is not.

| File | What it does |
|---|---|
| `share.js` | Text and password shares |
| `share_v2.js` | File shares: chunked upload and download, decryption, zip |
| `share_sw.js` | Service worker that turns decrypted data into a normal download |
| `docs/protocol.md` | The encryption scheme, what the server sees and what you still have to trust |
| `test/crypto.test.mjs` | Tests for the encryption, against values computed with a separate implementation |

Not in this repository: the server (storage, limits, deletion after download or expiry, abuse
reports), the HTML pages and styles, the QR code library, and the rest of rixate.com. You cannot
run Share from this code alone.

## Running the tests

With Node 20 or newer, from the repository root:

    node --test

No packages to install.

## Compare with the live site

The files here are the same files rixate.com serves. To check:

1. Download the live files:
   - https://rixate.com/static/js/share.js
   - https://rixate.com/static/js/share_v2.js
   - https://rixate.com/share/dl-sw.js (this is `share_sw.js`)
2. Compute their SHA-256 hash, for example with `sha256sum` (Linux), `shasum -a 256` (macOS) or
   `Get-FileHash` (Windows PowerShell).
3. Compare the result with `SHA256SUMS` in this repository.

You can also open the developer tools in your browser on the Share page and look at the scripts it
actually loaded.

## Reporting a problem

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
