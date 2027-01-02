# rego.blood site

[Blood Web](https://github.com/anomalyco/blood-web/tree/e0bcb2ca9cf91076653179434d17bd2b7ecc718e)
renders the [home page](generator/main.blood), [quickstart](generator/docs.blood),
[CLI reference](generator/cli.blood), [Wasm guide](generator/wasm.blood),
[API reference](generator/api.blood), [built-in catalog](generator/builtins.blood),
[llms.txt / llms-full.txt](generator/llms.blood) and 404 page as static HTML. The home page also mounts the [policy playground](playground/app.blood).
The same Blood code draws the initial result at build time and runs the
interactive examples in a browser WebAssembly module. Input stays local.

## Build and preview

Use Blood 0.0.28, Clang, Git, Bash and wasm-ld on PATH. Run from the repository root.

```sh
site/build.sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site/target/www
```

Open [the local site](http://127.0.0.1:8000/rego.blood/). The base path matches
GitHub Pages. The [workflow](../.github/workflows/site.yml) tests and builds
pull requests, then publishes pushes to main. Only the deploy job has write
access to Pages.

A separate workspace keeps Blood Web out of the library and CLI build. The
script copies the current package into the ignored target directory because
workspace members must live inside the workspace. Edit [the original](../pkg/rego)
and rerun the build. The lock file pins the framework and its dependencies.

## Check an edit

After building, run `python3 site/test_reference.py` from the repository root.
The Pages workflow runs the same check. It compares rendered signatures, errors
and built-in names against the library and checks highlights, links and copy
text. A temporary Blood project runs the published tests, compiles the Rego
samples and checks each built-in example against its JSON result comment.

Add built-ins to the relevant topic in [the catalog](generator/builtins.blood).
Each topic supplies a rule named `result` in the generated `demo` package.
The [tokenizer](playground/highlight.blood) is shared by the static guides
and playground presets. Render token text through Blood Web so that HTML
characters in policies stay escaped.

- Choose Launch check. Change fuel from 72 to 90 and run the policy. The
  decision should change from false to true. Reset restores the initial result.
- Enter broken JSON and run again. An error should replace the old result.
- Check the theme control, narrow screens, quickstart copy buttons and links.
  Only the home page should download WebAssembly.

The framework supplies its [MIT-licensed runtime](public/blood-web-license.txt).
Self-hosted Latin fonts come from Fontsource 6.0.2 for
[Plus Jakarta Sans](public/fonts/plus-jakarta-sans-LICENSE.txt) and
[IBM Plex Mono](public/fonts/ibm-plex-mono-LICENSE.txt). See the
[brand kit](../docs/assets/brand) for image sources.
