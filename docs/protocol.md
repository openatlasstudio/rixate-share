# Rixate Share: how the encryption works

All encryption and decryption happens in the browser with the Web Crypto API. The server stores
ciphertext and the sizes it needs to serve it. It never receives the key.

## Text and passwords (`share.js`)

- The link is `/share/s/<id>#<key>`. The key is 32 random bytes, base64url-encoded. It sits in the
  URL fragment, which browsers do not send to the server.
- The text is encrypted with AES-256-GCM under a random 12-byte IV.
- With an extra password, the AES key is `SHA-256(key || PBKDF2-SHA256(password, salt, 310000))`
  with a random 16-byte salt. The link alone then cannot decrypt the text.
- Stored blob: version byte (1 = no password, 2 = password), salt (16 bytes, version 2 only),
  IV (12 bytes), ciphertext with the GCM tag.

## Files (`share_v2.js`)

- The link is `/share/f/<sid>#<K>`, with K 32 random bytes, base64url-encoded.
- Extra password: `K' = SHA-256(K || PBKDF2-SHA256(password, salt, 310000))`. Without a password,
  `K' = K`.
- Check value: `check = base64url(HKDF-SHA256(K, info "rixate-share-v2 check")[:16])`. The server
  keeps only `SHA-256(check)`. A damaged or wrong link is refused before the send is opened, so it
  cannot use up a link that works once.
- Manifest `{v: 2, files: [{name, type, size, chunks}]}`: encrypted with AES-256-GCM under
  `HKDF(K', "manifest")`, with a random 12-byte IV in front. File names and types are inside the
  manifest, so the server does not see them.
- Files are split into 8 MiB chunks. Chunk `j` of file `i` is encrypted with AES-256-GCM under
  `HKDF(K', "file " + i)`. The IV is 4 zero bytes followed by `j` as a big-endian 64-bit integer.
  The additional data is `"v2|i|j|last"`, where `last` is 1 for the final chunk of a file. A chunk
  that is moved, swapped, left out or cut off fails to decrypt.
- Each file key is used for one file only, and each chunk index once per key. If a chunk upload is
  retried, the browser checks that the new ciphertext has the same GCM tag as before. A different
  tag means the file changed on disk, and the send stops instead of encrypting different data
  under the same IV.
- Files are read chunk by chunk with `File.slice` and written chunk by chunk on download, so a
  whole file is never held in memory. The exception is a browser without a service worker, where
  downloads up to 500 MB are assembled in memory.

## Downloads (`share_sw.js`)

The receiving page decrypts the chunks and hands the plain bytes to a service worker, which serves
them as a normal file download. Several files are packed into a zip file on the fly (stored, not
compressed). The service worker only answers download addresses that the page registered with it.

## What the server sees

- The number of files and the exact size of each file (ciphertext size minus 16 bytes per chunk).
- The length of the encrypted manifest, which gives a rough idea of how long the file names are
  together. The manifest is not padded.
- Whether the send has an extra password.
- IP addresses and times: when a send is created, opened and finished. For the daily limits it
  keeps a hash of the sender's IP address.
- Not the key, the password, the file names, the file types or the content.

## Sharing the link

The buttons for mail, WhatsApp and Telegram hand the link to an app on your device. The Teams
button opens Microsoft's share page with the full link, so Microsoft receives the link including
the key. Use copy and paste if you do not want that.

## What you still have to trust

Your browser loads this code from rixate.com every time. If that server were taken over, it could
serve different code that sends the key elsewhere, and publishing the source does not prevent
that. What the repository does give you is a way to check: compare the files your browser loads
with the files here, as described under "Compare with the live site" in the README.

The extra password uses PBKDF2-SHA256 with 310,000 iterations. Current advice for password
storage is higher. Here the password only adds to the key in the link: someone who wants to guess
it also needs the link itself.
