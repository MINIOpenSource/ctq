# CTQuery WebApp

Pure client-side, zero-dependency Certificate Transparency WebApp that queries [`miniopendata/tls-ct`](https://huggingface.co/datasets/miniopendata/tls-ct) directly from the browser via HTTP Range requests, Parquet Zone-Map/Bloom Filter pruning, and embedded Zstandard decompression.

## Files

- `src/index.template.html`: HTML5 shell
- `src/styles.css`: Dark sans-serif stylesheet
- `src/zstd_dec.js`: Embedded synchronous RFC 8878 Zstandard frame decompressor (derived from `fzstd` 0.1.1, MIT License)
- `src/ZSTD_LICENSE.txt`: MIT License text for `zstd_dec.js`
- `src/ct_logs.json`: CT log registry metadata
- `src/known_cas.json`: Known intermediate CA SHA-256 registry
- `src/app.js`: Parquet HTTP Range reader, Zone-Map & XXH64 Split-Block Bloom Filter pruner, RLE/Bit-Packed column decoder, ASN.1 DER X.509 parser, CT origin client, and UI controller
- `build_webapp.py`: Self-contained single-file HTML builder (resolves version automatically from Git tags or `--version`)

## Build

```bash
python3 webapp/build_webapp.py
```

Output is written to `webapp/dist/index.html` by default.
