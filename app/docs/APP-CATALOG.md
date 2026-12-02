# App catalog

The dashboard's **App catalog** page lists the free apps of the [Apps2Samsung community
packages](https://github.com/Apps2Samsung/tizen-community-packages) and installs them on this TV,
with the same checks in both directions: the catalog has to be the one Apps2Samsung published, and
the package has to be the one that catalog describes.

It is a page of Vetro's own dashboard. Nothing runs on your computer, nothing runs in the cloud, and
the TV does the work.

> [!WARNING]
> **This page is new and has not been run on a TV yet.** It is covered by unit tests on a PC (see
> [Testing below](#testing)). A first try on a real TV is exactly what it needs: if an install stops,
> the reason is on the page, and a [diagnostic report](DIAGNOSTIC-EXPORT.md) carries the same numbers
> without naming any app.

## Where it is

Dashboard sidebar → **App catalog**, right under **Apps and processes**. The sidebar marks the page
with a small number when an installed app has a newer version in the catalog, and the Apps and
processes page points back here when one of its apps came from the catalog.

## What the list is

Apps2Samsung publishes one signed document that describes its whole community catalog: name,
description, category, version, icon, package ID, required Tizen version, the download of every
package, the SHA-256 of each, flags (`root`, `closed-source`, `self-updating`), whether an app is for
adults, which certificate level it was published for, and a list of apps that were **taken out**
again with the reason. Late 2026 that is around 190 apps in eight categories, ten removals.

Vetro reads it from `https://apps2samsung.com/catalog/resolved.json.signed` and accepts it only if the
signature on the first line matches the Apps2Samsung public key built into
`app/service/catalog-key.js`. The key's SHA-256 fingerprint is written next to it in that file; if the
key in a copy of Vetro differs, the page stops working rather than trusting a different one.

Vetro keeps its own copy of that document on the TV (in the work folder, see
[Where things are stored](#where-things-are-stored)) and re-reads it when the page is opened after
ten minutes, when you press **Check the catalog**, or when half an hour has passed. A catalog that
describes itself as *older* than the copy on the TV is never accepted, so a rolled-back or replayed
answer cannot make Vetro offer an older package.

## What must be in place first: a signing certificate

A Samsung TV refuses a package that is not signed, and it only ever *updates* a package with the same
author certificate that installed it. The community packages are published **unsigned** — Apps2Samsung
signs them on your TV with your certificate, and Vetro does the same here.

So the page asks for a **signing profile** the first time: an *author* certificate and a *distributor*
certificate, each with its private key. Those are the `.pem` files you get from a Samsung developer
account (the same profile Apps2Samsung or Tizen Studio uses — `author.p12`/`issuer.pem` converted to
PEM is what the fields expect). Under the page's **Catalog settings** there is one text field for each
half, and a file picker next to each.

What Vetro does with them:

- It checks that the key actually belongs to the certificate, that neither is expired, and that the
  chain is a chain — a profile that fails any of that is refused, and nothing is written.
- It stores them in `certificates/` next to the service, with owner-only permissions (`0600`).
- It never sends them back to a browser and never writes them into a diagnostic report. The page only
  ever shows what the certificate says about itself: name, issuer, level, expiry, and the TV a
  distributor certificate names.
- A password-protected key is refused: export it unencrypted, or remove the password first.

Two things about the profile are worth knowing before you pick one:

- **Level.** Apps published for a *partner* certificate cannot be installed with a *public* one. The
  catalog names the level per app, the page refuses the mismatch before downloading anything.
- **The TV.** A distributor certificate names one device (`URN:tizen:deviceid=…`). If it names another
  TV, the installer will refuse the package. Vetro shows that fact instead of hiding it, but it cannot
  change it for you.

Because the dashboard speaks plain HTTP, pasting a key into that page sends it across your local
network in the clear. Do it with **Require pairing** on, on a network you control
([security notes](../../SECURITY.md)), and use **Remove the certificate** afterwards if you only
needed it for one install — the apps you installed keep working.

## What an install does

Press **Install** (or **Update**) on a row and the page follows along; the numbers are the same ones
the service reports:

| Step | Percent | What happens |
| --- | --- | --- |
| `check` | 5 | free space on the TV, the catalog's rules, the profile |
| `download` | 20 | one HTTPS GET of the package, capped while it streams |
| `open` | 32 | the ZIP is read and `config.xml` is checked against what the catalog claims |
| `sign` | 45 | author and distributor signature written on the TV |
| `install` | 60 | the package is put where the TV installer reads it, and `vd_appinstall` is called |
| `verify` | 85 | the app list is read back: is the package there, with the version named? |
| `done` | 100 | the catalog ledger records it, the staged file is deleted |

Two of those deserve emphasis:

- **The bytes are proven twice.** The download has to match the SHA-256 that the signed catalog names,
  and the package's own package ID has to match what the catalog names for that file. A file swapped
  on the way, or a catalog entry that no longer matches its download, stops the install before the TV
  sees anything.
- **"Installed" is read back, not assumed.** The old install path never checked whether the TV took
  the package. This page asks the app list afterwards and says which it got. If the app list disagrees,
  the page says it could not confirm — it does not call it a success.

A TV whose trust store is too old for today's certificates (Tizen 6 and older are known for this) is
retried once without TLS verification, and both the page and the report say so. The signature and the
digest are what prove these bytes, not the connection.

## What the page refuses, and why

The row says what it will do before you press anything:

- **`.tpk` — "use Apps2Samsung".** The door Vetro uses on this TV (`vd_appinstall`) takes `.wgt`
  packages. Around 14 of the ~190 entries are `.tpk`. Vetro lists them honestly and does not offer
  them.
- **Over 48 MB — "too large".** A package that big is a bad fit for the TV's flash and for a service
  that has to hold it while it signs it. The row names the actual size and points at Apps2Samsung,
  which streams differently. The limit is one constant in `community-catalog.js` (`MAX_PACKAGE`).
- **Removed from the catalog.** An app Apps2Samsung took out is never offered again, even while its
  file is still in the release. The row says the reason the catalog gave.
- **`needs Tizen x.y`.** The catalog's `required_version` is compared against this TV's Tizen version,
  read from the TV itself. An older TV gets the row marked, not an install attempt.
- **Root.** Exactly one app in the catalog asks for root access on the TV. It is confirmed first, in
  plain words, and nothing is sent until you say yes.
- **Adult / beta.** Adult entries are hidden until you switch them on under Catalog settings. Beta
  releases (the catalog has none right now) are hidden the same way and confirmed when shown.
- **Certificate level.** See the profile section above.
- **Not enough space.** Free space on the TV's flash is read before the download, with 8 MB left as
  margin. A package that will not fit is refused with the numbers.

Tags next to a name are read from the catalog: `closed-source`, `self-updating` (the app can update
itself outside Vetro's knowledge), `adult`, `beta`, and how many settings the app asks for. Apps that
were installed or updated through this page carry a `from catalog` tag, so you can tell which ones
this page is responsible for.

## Settings an app asks for

Some community apps need values before first start (an API key, a path). The catalog describes where
they go — a file inside the package and the line to write — and the page asks for those values during
install. Vetro edits that one file inside the package **before** signing it, which is why the order in
the table above has `sign` after `open`. A value that does not fit the pattern the catalog gives is
refused; a package whose file to write into is missing is refused rather than half-configured.

Afterwards, `verify` re-reads the package's signature: Vetro checks its own work, so a signer that
wrote the wrong bytes is caught on the TV instead of by the installer.

## Updates

An update is the same path: download, digest, patch settings, sign, install, read back. The catalog
version is compared with the version the TV's app list reports, matched by app ID and package ID.

Two rules are Samsung's, not Vetro's, and the page follows them:

- An app updates only with the **same author certificate** that installed it. A certificate that names
  a different author fails at the installer with `install failed[118, -12]`, and the page says what
  that means rather than showing the number alone.
- An app that the catalog **no longer lists** is never offered an update. It is reported once, in the
  update banner, as "no longer in the catalog" — so you know why nothing will ever change it. **Update
  all** skips those.

Catalog apps also appear where they belong in the rest of the dashboard: under **Apps and processes**
you see the hint pointing here, and the app itself is still an ordinary app you can disable, stop or
uninstall there.

## Where things are stored

| Path | On | What |
| --- | --- | --- |
| `/opt/usr/home/owner/share/vetro-catalog/catalog` | flash | the signed snapshot, `prefs.json`, the icon cache |
| `/opt/usr/home/owner/share/vetro-catalog/catalog/installed.json` | flash | the catalog ledger: what this page installed, when, which version |
| `/opt/usr/home/owner/share/vetro-catalog/certificates` | flash | the signing profile, `0600` |
| `/home/owner/share/tmp/vetro-catalog` | TV temp, not RAM | the package while it is checked, signed and handed over |

`VETRO_CATALOG_DIR` and `VETRO_CATALOG_STAGE` move those folders. `/tmp` is deliberately not used: on
these TVs it is memory, and a 40 MB package there takes memory from the apps you want to run. Icons
are cached by name and dropped oldest-first when the cache grows past a few hundred; each one is only
accepted if its SHA-256 matches the digest the catalog signed for it.

**Remove the certificate** deletes the profile and nothing else. Uninstalling an app from this page is
not offered: use **Apps and processes**, where Vetro already knows how to remove an app and what is
left behind.

## Testing

Covered by unit tests that run on a PC: `app/tests/community-catalog.test.cjs` (the signed catalog,
every rule above, the install order, a swapped file, an older catalog, icons),
`app/tests/community-page.test.cjs` (the page in a small fake DOM: which action a row offers, the
certificate notice, what an install sends), `app/tests/tizen-sign.test.cjs` and
`app/tests/wgt-zip.test.cjs` (the package and its signature: what Vetro signs, Vetro can verify, and a
changed file is named), `app/tests/x509.test.cjs` and `app/tests/cert-vault.test.cjs` (certificates:
name, level, expiry, and no key material in anything a browser can see).

Not covered yet, by anything: a TV. The parts most likely to need a first report are the certificate
profile in the form a real Samsung export gives, the `vd_appinstall` step, and whether the icon
pictures survive a TV's memory limits.

## Not copied from anywhere

The format, the rules about removed apps and the shape of the settings fields were read from the
Apps2Samsung documentation and from their TV client, which is GPL-3.0. **No code was copied** — that
license does not fit an MIT project, and Vetro's signer, ZIP reader, X.509 reader and catalog reader
are written here, from the packages themselves. `package.json` gained no dependency for any of it.
The notices are in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
