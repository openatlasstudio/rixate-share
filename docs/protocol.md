# How it works

Encryption and decryption happen in the browser, with the Web Crypto API. All random values come from
`crypto.getRandomValues`. The code is in `share/static/js/crypto.js`.

## Text

The link is `/share/s/<id>#<K>`. `K` is a random key of 32 bytes in base64url.

- The text is encrypted with AES-256-GCM and a random IV of 12 bytes.
- The AES key is `K`. With an extra password it is `SHA-256(K || PBKDF2-SHA256(password, salt, 310000))`, with a random
  salt of 16 bytes.
- The server stores a version byte (1, or 2 with a password), the salt (only in version 2), the IV and the ciphertext
  with its tag.
- `check` is the first 22 characters of `base64url(SHA-256("rixate-share-check:" || K))`.

## Files

The link is `/share/f/<id>#<K>`. With an extra password, `K' = SHA-256(K || PBKDF2-SHA256(password, salt, 310000))`.
Without one, `K' = K`. The keys below come from HKDF-SHA256 with an empty salt.

- `check` is `HKDF(K, "rixate-share-v2 check")`, 16 bytes in base64url.
- The manifest `{v: 2, files: [{name, type, size, chunks}]}` is encrypted with AES-256-GCM under `HKDF(K', "manifest")`.
  A random IV of 12 bytes precedes it.
- Files are split into chunks of 8 MiB. Chunk `j` of file `i` is encrypted with AES-256-GCM under
  `HKDF(K', "file " + i)`. The IV is four zero bytes and `j` as a 64-bit big-endian number. The additional data is
  `"v2|i|j|last"`, with `last` 1 for the last chunk of a file and 0 for the others. A chunk that was moved, swapped or
  cut off does not decrypt.

A chunk index is used once per key. When an upload is retried, the chunk is read and encrypted again. The browser
compares the new tag with the first one. If they differ, the file on disk has changed, and the send stops: otherwise
two different contents would be encrypted with the same IV.

## Opening a link

A visit to the page does not use up the link, so a program that previews links does no harm. The recipient first clicks
a button. The browser then sends `check`. The server compares its hash with the stored one, so a link that was damaged
on the way is refused without using it up.

A text is returned at once. For the last time a link works, the server deletes the text in the same step.

For files, the browser also sends a random download token, and the server returns the manifest. The token belongs to one
visit and works for 12 hours, also when the storage time ends earlier. When the answer got lost, the browser can ask
again with the same token without using the link twice. After the download the browser tells the server that it is done. The files are
deleted when the link has been used the chosen number of times and every download is done or out of time, or when the
storage time is over and nobody is downloading any more.

The page decrypts the chunks and passes them to a service worker (`sw.js`), which hands them to the browser as a normal
download. Without service workers, as in a private window of Firefox, a download is put together in memory. Several files
as one zip then stop at 500 MB.

## What the server knows

- The number of files and the size of each file, or the length of a text.
- The length of the encrypted manifest, which says something about the length of the file names. It is not padded.
- Whether there is an extra password.
- When a send was created, opened and downloaded, and how often.
- The IP address during a request. For the limits it keeps a keyed hash of the address, for 25 hours at most.
- The hashes of the tokens and of `check`.

It does not receive the key, the password, the names and types of the files or their content.

The row of a text goes when the text goes. When a send of files is over, the manifest, the salt and the hash of `check`
are erased with the files. The numbers, sizes and times stay for another seven days, so the status page can show what
happened. Abuse reports stay for 90 days.

The server also counts per day how many texts and files were sent and opened, and how many bytes. These totals have no
link to a send or an address. The only cookie, `rx_lang`, remembers a language that was chosen on the page.

## Passing the link on

The buttons for mail, WhatsApp and Telegram hand the link to an app on your device. The button for Teams opens a page of
Microsoft with the full link in its address, so Microsoft receives the key too. Copy the link yourself if you do not
want that.

## What you have to trust

The browser loads this code from the server at every visit. Whoever controls the server could serve other code, which
sends the key along. Publishing the source does not prevent that. You can compare what your browser loads with the
files in `share/static/js`, or run your own installation.

PBKDF2 with 310,000 rounds is less than what is now recommended for stored passwords. The extra password is an addition
to the key in the link: guessing it is only useful to somebody who also has the link.
