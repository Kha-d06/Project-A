# Vendored code

| File | Upstream | Version | Licence | SHA-256 |
|---|---|---|---|---|
| `jsQR.js` | [jsQR](https://github.com/cozmo/jsQR), `dist/jsQR.js` from the npm package | 1.4.0 | Apache-2.0 (`jsQR.LICENSE`) | `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` |

The file is byte-for-byte the published one, so it can be checked:

```sh
npm pack jsqr@1.4.0 && tar -xzf jsqr-1.4.0.tgz package/dist/jsQR.js && sha256sum package/dist/jsQR.js
```

`test/qr.test.js` fails if the file changes without this table and the test's
pinned hash being updated together. The add-on has no build step, so no other
copy of jsQR is used. jsQR contains no `eval` or `new Function`.
