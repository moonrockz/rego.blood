"""Check the generated reference against the library and run its examples."""

from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SITE = Path(__file__).resolve().parent
WWW = SITE / "target/www/rego.blood"
LIB = SITE.parent / "pkg/rego"


class Page(HTMLParser):
    def __init__(self, route):
        super().__init__()
        self.code = []
        self.copy = []
        self.blocks = []
        self.in_pre = False
        self.ids = set()
        self.links = set()
        self.current = None
        self.feed((WWW / route / "index.html").read_text())
        self.close()
        assert self.links <= self.ids, self.links - self.ids
        assert self.copy == self.blocks, route

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            assert attrs["id"] not in self.ids, attrs["id"]
            self.ids.add(attrs["id"])
        if attrs.get("href", "").startswith("#"):
            self.links.add(attrs["href"][1:])
        if "data-bw-copy" in attrs:
            self.copy.append(attrs["data-bw-copy"])
        if tag == "pre":
            self.in_pre = attrs.get("class") != "signature"
        if tag == "code":
            self.current = []
            self.rego = self.keyword = False
        if self.current is not None:
            self.rego |= attrs.get("class") == "language-rego"
            self.keyword |= self.rego and attrs.get("class") == "keyword"

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag == "pre":
            self.in_pre = False
        if tag == "code":
            text = "".join(self.current)
            if self.in_pre:
                self.blocks.append(text)
            if text.startswith("package ") or 'r#"package ' in text:
                assert self.rego and self.keyword, text
            self.code.append(text)
            self.current = None


def check_inventory(api, builtins):
    signatures = {" ".join(s.split()) for s in api.code if s.startswith("pub fn ")}
    actual = {line.removesuffix(" {") for path in LIB.glob("*.blood")
              for line in path.read_text().splitlines() if line.startswith("pub fn ")}
    assert signatures == actual, signatures ^ actual
    variants = (LIB / "policy.blood").read_text().split("pub enum Error {")[1].split("\n}")[0]
    for variant in variants.strip().splitlines():
        assert variant.strip() in api.code, variant

    registry = (LIB / "builtins.blood").read_text().split("fn builtin_arity(")[1].split("_ => .None")[0]
    names = set(re.findall(r'"([\w.]+)"', registry)) | {"set"}
    documented = {s.split("(")[0] for s in builtins.code if re.match(r"^[\w.]+\(", s)}
    assert names == documented, names ^ documented
    assert names <= builtins.ids, names - builtins.ids


def run_examples(pages):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shutil.copytree(LIB, root / "rego", ignore=shutil.ignore_patterns("*_tests.blood"))
        (root / "workspace.blood").write_text(
            'Workspace { members: ["rego", "shipping"], toolchain: "0.0.28" }')
        client = root / "shipping"
        client.mkdir()
        (client / "package.blood").write_text(
            'Package { name: "shipping", caps: [], deps: [Dep { name: "rego" }] }')
        for i, source in enumerate(s for page in pages for s in page.copy):
            if source.startswith("namespace shipping"):
                (client / f"example{i}_tests.blood").write_text(source)
            elif source.startswith("package "):
                # Test exactly what Copy returns, including comments and escapes.
                body = f'let policy = rego.compile(r##"{source}"##)?\n'
                if source.startswith("package demo\n"):
                    expected = source.rsplit("\n# ", 1)[1]
                    body += f'''let options = rego.Options {{ random_seed: .Some([0u8; 16]) }}
                    let value = rego.evaluate_with_options(policy, "data.demo.result", .Some(.Null),
                        std.json.object().finish(), options)?
                    let expected = std.json.Value.parse(r##"{expected}"##)?
                    assert value.is_some()
                    assert (value ?? .Null).encode() == expected.encode()'''
                else:
                    body += 'assert !policy.package_name.is_empty()'
                (client / f"policy{i}_tests.blood").write_text(
                    f'namespace shipping\n\ntest "policy {i}" {{\n{body}\n}}\n')
        subprocess.run(["blood", "--frozen", "test", "--engine", "native"], cwd=client, check=True)


if __name__ == "__main__":
    quickstart = Page("start")
    cli = Page("cli")
    wasm = Page("wasm")
    api = Page("reference")
    builtins = Page("reference/builtins")
    check_inventory(api, builtins)
    run_examples([quickstart, cli, wasm, api, builtins])
    assert "playground.wasm" not in (WWW / "cli/index.html").read_text()
    assert "playground.wasm" not in (WWW / "wasm/index.html").read_text()
    assert (WWW / "install.sh").read_text().startswith("#!/bin/sh\n")
    assert "rego-blood.exe" in (WWW / "install.ps1").read_text()

    llms = (WWW / "llms.txt").read_text()
    assert llms.startswith("# rego.blood\n")
    for path in ["/start/", "/cli/", "/wasm/", "/reference/", "/reference/builtins/", "/llms-full.txt", "/install.sh", "/install.ps1"]:
        assert f"https://moonrockz.github.io/rego.blood{path}" in llms, path

    llms_full = (WWW / "llms-full.txt").read_text()
    for path in LIB.glob("*.blood"):
        for line in path.read_text().splitlines():
            if line.startswith("pub fn "):
                sig = line.removesuffix(" {")
                assert sig in llms_full, f"missing in llms-full.txt: {sig}"
    registry = (LIB / "builtins.blood").read_text().split("fn builtin_arity(")[1].split("_ => .None")[0]
    for name in set(re.findall(r'"([\w.]+)"', registry)) | {"set"}:
        assert f"`{name}(" in llms_full, f"missing built-in in llms-full.txt: {name}"
