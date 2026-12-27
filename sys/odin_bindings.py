#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""
Generate the bindings of an Odin package for the Odin code of other libraries.

Importing the package itself would compile its functions and its state a second
time into the other library. The bindings contain the same types, constants and
helpers, but only foreign declarations of the exported functions, which are
linked from the shared library. Variables that are not exported, and everything
that uses them, are left out, because there must only be one instance of them.

The sources are not parsed completely. It is enough that they are formatted as
usual: declarations start in the first column, and everything else of them is
indented or starts with a closing bracket.
"""

import argparse
import re
import sys
from pathlib import Path

NAME = r"[A-Za-z_]\w*"
STRING = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])+\'')


class Declaration:
    def __init__(self, path, lines):
        self.path = path
        code = [line for line in lines if not line.startswith("//")]
        self.attributes = ""
        while code and code[0].startswith("@"):
            self.attributes += code.pop(0)
        self.first = code[0] if code else ""
        self.code = "\n".join(code)
        self.text = "\n".join(lines)
        self.exported = "export" in self.attributes
        self.private = "file" in self.attributes
        self.names = []
        self.kind = self.classify()
        plain = STRING.sub('""', re.sub(r"//.*", "", self.code))
        # Fields and enumerators are not references to declarations.
        plain = re.sub(rf"^(\s+)(?:{NAME}, )*{NAME}:(?![:=]|$)", r"\1", plain, flags=re.M)
        if re.match(rf"{NAME} :: (?:enum|bit_set\[enum)\b", self.first):
            plain = re.sub(rf"^(\s+){NAME}(?=,| *=)", r"\1", plain, flags=re.M)
        self.references = set(re.findall(r"(?<![\w.])" + NAME, plain))

    def classify(self):
        if self.first.startswith(("import ", "foreign import ")):
            return "import"
        if self.first.startswith("foreign"):
            self.names = re.findall(rf"^\t({NAME}) ?::? ", self.code, re.M)
            return "foreign"
        if self.first.startswith("when "):
            self.names = sorted(set(re.findall(rf"^\t({NAME}) ::", self.code, re.M)))
            # A block whose other branch is not indented is not complete.
            if not self.names and self.code.rstrip().endswith("\n}"):
                self.names = re.findall(rf"^\t\t({NAME}) :: proc.*---$", self.code, re.M)
                self.private = '@(private = "file"' in self.code
            return "constant" if self.names else "check"
        if self.first.startswith("#"):
            return "check"
        match = re.match(rf"({NAME})\s*:(.*)", self.first)
        if not match:
            sys.exit(f"{self.path}: unknown declaration: {self.first}")
        self.names = [match[1]]
        rest = match[2]
        if rest.startswith(":"):
            procedure = re.match(r'(?:#force_\w+ )*proc\b(?!\s*{)', rest[1:].strip())
            # A procedure type has no body.
            return "procedure" if procedure and self.code.rstrip().endswith("}") else "constant"
        # `name: type : value` is a constant.
        return "constant" if re.search(r"\w\]? :(?: |$)", rest) else "variable"

    def signature(self):
        """The foreign declaration of an exported procedure or variable."""
        if self.kind == "variable":
            match = re.match(rf"{NAME}\s*:\s*([^=\s][^=]*)", self.first)
            if not match:
                sys.exit(f"{self.path}: the exported variable needs an explicit type: {self.first}")
            return match[0].rstrip()
        lines = self.code.rstrip().split("\n")
        if len(lines) == 1:
            return lines[0][: lines[0].rindex("{")].rstrip() + " ---"
        end = next(i for i, line in enumerate(lines) if line.endswith("{") and (i == 0 or not line[0].isspace()))
        head = "\n".join(lines[: end + 1])[:-1].rstrip()
        return head.replace("#force_inline ", "").replace("#force_no_inline ", "") + " ---"


def split(path):
    """Split a file into its declarations with their comments and attributes."""
    declarations = []
    current = []
    has_code = False
    raw = False
    for line in path.read_text(encoding="utf-8").split("\n"):
        # The lines of a raw string can start in the first column.
        starts = line and not raw and not line[0].isspace() and line[0] not in "})"
        # What is left of a complete string has no quotes.
        quotes = line if raw else re.sub(r"//.*", "", STRING.sub("", line))
        raw ^= quotes.count("`") % 2 == 1
        if starts and has_code:
            declarations.append(current)
            current = []
            has_code = False
        # A comment which is followed by an empty line belongs to nothing.
        if not line and not has_code:
            current = []
            continue
        current.append(line)
        has_code = has_code or bool(starts and line[0] not in "/@")
    if has_code:
        declarations.append(current)
    return [Declaration(path, lines) for lines in declarations if not any(line.startswith("package ") for line in lines)]


def select(files):
    """Return the declarations that can be used without the ones left out."""
    package = {}
    local = {path: {} for path in files}
    for path, declarations in files.items():
        for declaration in declarations:
            for name in declaration.names:
                (local[path] if declaration.private else package)[name] = declaration

    def dependencies(declaration):
        scope = local[declaration.path]
        if declaration.exported:
            # Only the types matter of an exported declaration, not its body.
            names = set(re.findall(r"(?<![\w.])" + NAME, declaration.signature()))
        else:
            names = declaration.references
        found = {scope.get(name) or package.get(name) for name in names.difference(declaration.names)}
        return {d for d in found if d and (d.kind == "constant" or not declaration.exported)}

    everything = [declaration for declarations in files.values() for declaration in declarations]
    excluded = {d for d in everything if d.kind == "variable" and not d.exported}
    changed = True
    while changed:
        changed = False
        for declaration in everything:
            if declaration.kind not in ("procedure", "constant", "variable") or declaration in excluded:
                continue
            # An exported function cannot be left out silently.
            if declaration.kind == "procedure" and declaration.exported:
                continue
            if dependencies(declaration) & excluded:
                excluded.add(declaration)
                changed = True

    selected = set()
    pending = [
        d for d in everything
        if d not in excluded and (d.exported or not d.private) and d.kind not in ("import", "check")
    ]
    while pending:
        declaration = pending.pop()
        if declaration in selected:
            continue
        selected.add(declaration)
        needed = dependencies(declaration)
        if wrong := needed & excluded:
            sys.exit(f"{declaration.path}: {declaration.names} needs the variable {[d.names for d in wrong]}")
        pending.extend(needed)
    return selected


def build_tags(path):
    """The lines which limit a file to some systems."""
    return "".join(re.findall(r"^#\+build .*\n", path.read_text(encoding="utf-8"), re.M))


def render(package, declarations, selected):
    exported = [d.signature() for d in declarations if d in selected and d.exported]
    others = [d.text.rstrip() for d in declarations if d in selected and not d.exported]
    body = "\n\n".join(others)
    if exported:
        body += '\n\n@(default_calling_convention = "c")\nforeign _ {\n'
        body += "\n".join("\t" + line for signature in exported for line in signature.split("\n"))
        body += "\n}"
    imports = []
    for declaration in declarations:
        if declaration.kind != "import":
            continue
        match = re.match(rf'(?:foreign )?import (?:({NAME}) )?"(?:[^"]*[:/])?([^"/:]+)"', declaration.first)
        name = match[1] or match[2]
        if re.search(rf"(?<![\w.]){name}(?:\.| {{)", body):
            imports.append(declaration.first)
            if declaration.first.startswith("import "):
                # Odin does not check polymorphic procedures before they are used,
                # so -vet takes an import for unused if only they need it.
                imports.append(f"_ :: {name}")
    return f"// Generated by sys/odin_bindings.py, do not edit.\npackage {package}\n\n" + "\n".join(imports) + "\n\n" + body.strip() + "\n"


def main():
    parser = argparse.ArgumentParser(description="Generate the bindings of an Odin package.")
    parser.add_argument("output", type=Path, help="directory of the generated package")
    parser.add_argument("sources", type=Path, nargs="+", help="all files of the package")
    arguments = parser.parse_args()
    files = {path: split(path) for path in arguments.sources}
    package = re.search(rf"^package ({NAME})", arguments.sources[0].read_text(encoding="utf-8"), re.M)[1]
    selected = select(files)
    arguments.output.mkdir(parents=True, exist_ok=True)
    for path, declarations in files.items():
        text = build_tags(path) + render(package, declarations, selected)
        (arguments.output / path.name).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
