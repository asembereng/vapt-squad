# Report brands

`--brand <name>` loads `assets/brands/<name>.json`; `--brand path/to/file.json` loads any file; `--brand client` loads `assessment/final/brand.json`.

```json
{ "name": "acme", "primary": "#0B3D91", "accent": "#F2A900", "font": "Avenir", "fallback": "Arial", "by": "Acme Security Ltd" }
```

`by` adds a "Prepared by" line to the engagement table and the footer. Keep company brands in your own fork or outside the skill folder if you do not want them published.
