# Vendored WPT `data:` URL and MIME fixtures

These files are verbatim copies of the Web Platform Tests resources used to
verify the HTML `document_images` `data:image/*` lane offline. They are test
fixtures only and are never compiled into the shipped library.

Source repository: <https://github.com/web-platform-tests/wpt> (3-Clause BSD
License, reproduced in [`LICENSE.md`](LICENSE.md); upstream
<https://github.com/web-platform-tests/wpt/blob/master/LICENSE.md>).

Retrieved 2026-12-19 from WPT `master` at commit
`ba885e561ace91f25d4517ad1f92100c692a7a12`.

| File | WPT path | WPT blob SHA | SHA-256 |
|---|---|---|---|
| `base64.json` | `fetch/data-urls/resources/base64.json` | `01f981a6502aec41351de52519c5437d6c77a609` | `0cdb75b4fcc46e4a6caa0e3b0005157a0d0be03e00bcf7b7054a045b1267568d` |
| `data-urls.json` | `fetch/data-urls/resources/data-urls.json` | `f318d1f3e547d3d5b98ec737c231178f796166db` | `b3be3d6e1d0eb7f1b5b20d7410d30cb76216d41c9fe3d8364446abecff88bba5` |
| `mime-types.json` | `mimesniff/mime-types/resources/mime-types.json` | `ea5c1a680cffb92b7d25a81c60e4b0986f6999ce` | `ad9f94d2b86d45a5156daab864b1c047df9105d09eab1fd2310a70b27f76b34a` |

Replay mapping in `src/documents_impl/tests/html_images.rs`:

- `base64.json` rows become `<img src="data:image/png;base64,<row input>">`.
  A decoded byte array must emit one image with those exact bytes; a `null`
  row must emit no image and one bounded malformed-base64 diagnostic.
- `data-urls.json` rows are embedded as `<img src="...">`. Rows whose expected
  MIME type has an `image/*` top-level type must emit one image with the exact
  expected decoded body and essence; every other row (including `null` rows and
  the default `text/plain` fallback) must emit nothing and record no
  diagnostic.
- `mime-types.json` object rows are embedded as `<img src="data:<input>,X">`.
  Every row must emit no image and no diagnostic: malformed or non-image MIME
  headers never promote a `data:` URL into the image lane.
