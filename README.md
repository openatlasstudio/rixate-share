# Rixate Share

Open source file sharing that you can run on your own server. Send files, passwords and short texts with a link that
stops working after it has been used. The browser encrypts everything before the upload. The key is in the part of the
link after the `#`, which browsers do not send to a server.

This is the complete code of [rixate.com/share](https://rixate.com/share): the pages, the browser code and the server.
Only our own header, company details, statistics and advertising are not here.

- Up to 20 GB and 20 files per send, stored for 1 hour, 24 hours or 7 days
- A link works 1, 5 or 20 times
- Optional extra password
- A private status page shows the sender whether the link has been opened
- Large downloads go straight to disk, several files together as a zip
- English and Dutch

The server is Python (FastAPI) with an SQLite database and a folder of encrypted files. The browser code is plain
JavaScript without a build step.

## Run it

    pip install -r requirements.txt
    uvicorn --factory share.app:create_app --no-access-log

Then open http://localhost:8000. Browsers only encrypt on `localhost` and over HTTPS, so a real installation needs a
reverse proxy with a certificate.

With Docker, change the address in `compose.yaml` and make the data folder writable for the user in the container:

    mkdir data && sudo chown 10001 data
    docker compose up -d

An example for Caddy:

    share.example.com {
        reverse_proxy 127.0.0.1:8000
    }

The limits per visitor use the address that the proxy passes on in `X-Forwarded-For`. `FORWARDED_ALLOW_IPS` says which
proxies uvicorn believes. `compose.yaml` lists the private networks that Docker uses. Do not make it `*`: visitors could
then send a false address and pass the limits.

## Settings

| Variable | Default | |
|---|---|---|
| `SHARE_URL` | `http://localhost:8000` | Public address |
| `SHARE_DATA` | `data` | Folder for the database and the files |
| `SHARE_NAME` | `Rixate Share` | Name on the pages |
| `SHARE_CONTACT` | | E-mail address in the footer |
| `SHARE_SOURCE_URL` | this repository | Link to the source code |
| `SHARE_CAPACITY_GB` | `85` | Total size of all stored files |
| `SHARE_MAX_SEND_GB` | `20` | Size of one send |
| `SHARE_DAY_SENDS` | `20` | Sends per visitor per day |
| `SHARE_DAY_GB` | `20` | Total size per visitor per day |
| `SHARE_BIG_SEND_GB` | `5` | Larger sends are kept for 24 hours at most |
| `SHARE_SITE` | | Folder with your own additions, see below |

Uploads and texts are refused when less than 5 GB of the disk would be left.

`SHARE_SITE` can hold `templates/site/*.html` (included in the pages at the places marked in `share/templates`),
`locales/en.json` and `locales/nl.json` (replace or add texts) and `static/` (your own images and styles).

If you change the code and let others use your version, the license asks you to offer them your source code. Set
`SHARE_SOURCE_URL` to the place where they can find it.

## Look after it

    python -m share stats
    python -m share reports

The first command shows how often Share was used, the second lists the abuse reports. A report deletes the files
immediately.

## Tests

    pip install -r requirements-dev.txt
    playwright install
    pytest
    node --test

`node --test` also needs Python, to read the zip files it makes. Set `PYTHON` if it is not called `python3`.
`pytest tests/browser` sends and receives real files in Chromium, Firefox and WebKit. Leave that folder out for a quick
run.

## How it works

[docs/protocol.md](docs/protocol.md) describes the encryption, what the server stores and what you still have to trust.
Report security problems as described in [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE). Included from others: the [Inter](https://rsms.me/inter/) font (SIL Open Font License) and
[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) by Kazuhiko Arase (MIT).
