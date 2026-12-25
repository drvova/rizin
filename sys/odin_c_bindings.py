#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""
Generate an Odin package with the declarations of a C library.

The layout and the enumerators of a third-party library depend on its version.
The declarations are therefore generated from the headers that the build uses.

The headers are preprocessed by the C compiler. Only what they declare
themselves is translated, not what they include from elsewhere:

* Structs, unions and typedefs keep their names and fields. An underscore is
  added to a field whose name is a keyword of Odin.
* An enum is an alias of `i32` or `u32`. Enumerators are untyped constants with
  their C names, because C libraries mix them with plain integers.
* Macros without parameters are included if they are integer constants.
* Functions are foreign declarations. Inline functions are left out.
"""

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])+\'|\.\.\.|<<|>>|\w+|\S')
KEYWORDS = set(
    "asm auto_cast bit_field bit_set break case cast context continue defer distinct do dynamic else enum "
    "fallthrough for foreign if import in map matrix not_in or_break or_continue or_else or_return package "
    "proc return struct switch transmute typeid union using when where".split()
)
BASIC = {
    "_Bool": "bool",
    "bool": "bool",
    "char": "char",
    "signed char": "i8",
    "unsigned char": "u8",
    "short": "i16",
    "unsigned short": "u16",
    "int": "i32",
    "signed": "i32",
    "signed int": "i32",
    "unsigned": "u32",
    "unsigned int": "u32",
    "long": "int",
    "unsigned long": "uint",
    "long long": "i64",
    "unsigned long long": "u64",
    "float": "f32",
    "double": "f64",
    "size_t": "uint",
    "ssize_t": "int",
    "ptrdiff_t": "int",
    "intptr_t": "int",
    "uintptr_t": "uintptr",
    "va_list": "^rawptr",
    **{f"{sign}int{bits}_t": f"{sign or 'i'}{bits}" for sign in ("", "u") for bits in (8, 16, 32, 64)},
}
BASIC_WORDS = {word for name in BASIC for word in name.split()}


class UnsignedLong(ast.NodeTransformer):
    """Replace unary pluses by the conversion to `unsigned long`."""

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if not isinstance(node.op, ast.UAdd):
            return node
        return ast.BinOp(node.operand, ast.BitAnd(), ast.Constant((1 << 64) - 1))


class Translator:
    def __init__(self):
        self.constants = {}
        self.types = {}
        self.functions = {}
        self.tokens = []
        self.position = 0
        self.is_packed = False

    def fail(self, message):
        near = " ".join(self.tokens[max(self.position - 8, 0) : self.position + 8])
        sys.exit(f"odin_c_bindings: {message} near: {near}")

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else ""

    def next(self):
        token = self.peek()
        self.position += 1
        return token

    def accept(self, token):
        if self.peek() == token:
            self.position += 1
            return True
        return False

    def expect(self, token):
        if not self.accept(token):
            self.fail(f"expected `{token}`")

    def skip_group(self, opening, closing):
        depth = 1
        while depth:
            token = self.next()
            if not token:
                self.fail(f"missing `{closing}`")
            depth += (token == opening) - (token == closing)

    def skip_attributes(self):
        while self.accept("__attribute__"):
            self.expect("(")
            start = self.position
            self.skip_group("(", ")")
            if any("packed" in token or "aligned" in token for token in self.tokens[start : self.position]):
                self.fail("an attribute that changes the layout is not supported")

    def evaluate(self, tokens):
        """The value of an integer constant expression, None if it is something else."""
        code = []
        # A cast becomes a unary plus, which has the same precedence and is not used otherwise.
        for token in TOKEN.findall(" ".join(tokens).replace("( unsigned long )", "+")):
            if re.match(r"\d", token):
                digits = re.sub(r"[uUlL]+$", "", token)
                if not re.fullmatch(r"0[xX][\da-fA-F]+|\d+", digits):
                    return None
                octal = re.fullmatch(r"0\d+", digits)
                code.append(str(int(digits, 8 if octal else 0)))
            elif re.fullmatch(r"'[^\\]'", token):
                code.append(str(ord(token[1])))
            elif token in self.constants:
                code.append(f"({self.constants[token]})")
            elif token in ("(", ")", "+", "-", "*", "/", "%", "|", "&", "^", "~", "<<", ">>", "<", ">"):
                code.append("//" if token == "/" else token)
            else:
                return None
        try:
            tree = ast.parse(" ".join(code), mode="eval")
        except SyntaxError:
            return None
        if any(isinstance(node, (ast.Call, ast.Tuple)) for node in ast.walk(tree)):
            return None
        tree = ast.fix_missing_locations(UnsignedLong().visit(tree))
        return int(eval(compile(tree, "constant", "eval"), {"__builtins__": {}})) if code else None

    def expression(self, *ends):
        start = self.position
        depth = 0
        while depth or self.peek() not in ends:
            token = self.next()
            if not token:
                self.fail("unfinished expression")
            depth += (token == "(") - (token == ")")
        value = self.evaluate(self.tokens[start : self.position])
        if value is None:
            self.fail("not an integer constant")
        return value

    def enumeration(self):
        values = [-1]
        while not self.accept("}"):
            name = self.next()
            self.skip_attributes()
            values.append(self.expression(",", "}") if self.accept("=") else values[-1] + 1)
            self.constants[name] = values[-1]
            self.accept(",")
        low, high = min(values[1:]), max(values[1:])
        if low < -(1 << 31) or high >= 1 << (31 if low < 0 else 32):
            self.fail("the enum does not have the size of an int")
        return "i32" if low < 0 else "u32"

    def record(self, kind, indent):
        lines = [f"struct {'#raw_union ' * (kind == 'union')}{'#packed ' * self.is_packed}{{"]
        tab = "\t" * (indent + 1)
        while not self.accept("}"):
            base = self.base_type(indent + 1)
            if self.accept(";"):
                if not base.startswith("struct"):
                    self.fail("a field without a name")
                lines.append(f"{tab}using _: {base},")
                continue
            while True:
                name, field = self.declarator(base)
                lines.append(f"{tab}{field_name(name)}: {field},")
                if self.accept(";"):
                    break
                self.expect(",")
        return "\n".join(lines + ["\t" * indent + "}"])

    def base_type(self, indent=0):
        self.skip_attributes()
        words = []
        while True:
            token = self.peek()
            if token in ("const", "volatile", "extern"):
                self.next()
            elif token in ("struct", "union", "enum") and not words:
                kind = self.next()
                self.skip_attributes()
                tag = self.next() if re.match(r"[A-Za-z_]", self.peek()) else ""
                self.skip_attributes()
                if not self.accept("{"):
                    return tag
                body = self.enumeration() if kind == "enum" else self.record(kind, 0 if tag else indent)
                self.skip_attributes()
                if not tag:
                    return body
                self.types[tag] = body
                return tag
            elif token in BASIC_WORDS and (not words or words[-1] in BASIC_WORDS):
                words.append(self.next())
            elif not words and re.match(r"[A-Za-z_]", token):
                return "va_list" if token == "__builtin_va_list" else self.next()
            else:
                break
        if words and words[-1] == "int" and len(words) > 1 and words[-2] in ("short", "long"):
            words.pop()
        if " ".join(words) == "void":
            return "void"
        if " ".join(words) not in BASIC:
            self.fail(f"unknown type `{' '.join(words)}`")
        return BASIC[" ".join(words)]

    def declarator(self, base):
        """The name and the Odin type of a declarator after its base type."""
        pointers = 0
        while True:
            if self.accept("*"):
                pointers += 1
            elif self.peek() in ("const", "volatile", "__restrict", "restrict"):
                self.next()
            else:
                break
        for _ in range(pointers):
            base = {"void": "rawptr", "char": "cstring"}.get(base, "^" + base)
        base = re.sub(r"^char$", "u8", base)
        if self.accept("("):
            pointers = 0
            while self.peek() == "*" or self.peek().startswith("CAPSTONE_API"):
                pointers += self.next() == "*"
            name = self.next()
            self.expect(")")
            self.expect("(")
            procedure = f'proc "c" {self.parameters(base)}'
            return name, "^" * (pointers - 1) + procedure
        name = self.next() if re.match(r"[A-Za-z_]", self.peek()) else ""
        self.skip_attributes()
        sizes = []
        while self.accept("["):
            sizes.append(0 if self.peek() == "]" else self.expression("]"))
            self.expect("]")
        if self.peek() == ":":
            self.fail("bit fields are not supported")
        return name, "".join(f"[{size}]" for size in sizes) + base

    def parameters(self, result):
        parameters = []
        while not self.accept(")"):
            if self.accept("..."):
                parameters.append("#c_vararg args: ..any")
                continue
            name, kind = self.declarator(self.base_type())
            if kind == "void":
                continue
            # An array parameter is a pointer.
            kind = "^" + kind if self.types.get(kind, "").startswith("[") else re.sub(r"^\[\d+\]", "[^]", kind)
            parameters.append(f"{field_name(name) or f'_{len(parameters)}'}: {kind}")
            self.accept(",")
        return f"({', '.join(parameters)})" + ("" if result == "void" else f" -> {result}")

    def declaration(self):
        if self.accept(";"):
            return
        if self.accept("_Pragma_pack"):
            self.is_packed = self.next() == "push"
            return
        if self.accept("_Static_assert"):
            self.expect("(")
            self.skip_group("(", ")")
            return
        is_typedef = self.accept("typedef")
        if self.peek() in ("static", "inline", "__inline", "__inline__"):
            while self.peek() not in ("{", ";"):
                self.next()
            if self.next() == "{":
                self.skip_group("{", "}")
            return
        base = self.base_type()
        while not self.accept(";"):
            name, kind = self.declarator(base)
            if is_typedef:
                if self.accept("("):
                    kind = f'proc "c" {self.parameters(kind)}'
                if name != kind:
                    self.types[name] = kind
            elif self.accept("("):
                self.functions[name] = f"proc{self.parameters(kind)}"
                self.skip_attributes()
            else:
                self.fail("variables are not supported")
            self.accept(",")

    def translate(self, source, macros):
        self.tokens = TOKEN.findall(source)
        while self.peek():
            self.declaration()
        # A macro can use one that is defined later.
        for name, body in macros.items():
            for _ in range(8):
                expanded = [t for token in body for t in macros.get(token, [token])]
                if expanded == body:
                    break
                body = expanded
            value = self.evaluate(body)
            if value is not None and name not in self.constants:
                self.constants[name] = value


def field_name(name):
    return name + "_" if name in KEYWORDS else name


def preprocess(compiler, header, prefixes):
    """The code and the macros of the headers with one of the prefixes in their path."""
    command = [*compiler, "-E", "-dD", "-x", "c", "-"]
    result = subprocess.run(command, input=f"#include <{header}>\n", capture_output=True, text=True, check=False)
    if result.returncode:
        sys.exit(f"odin_c_bindings: {' '.join(command)}\n{result.stderr}")
    code, macros, files, wanted = [], {}, set(), False
    for line in result.stdout.splitlines():
        marker = re.match(r'# \d+ "(.*)"', line)
        if marker:
            wanted = any(prefix in marker[1] for prefix in prefixes)
            if wanted:
                files.add(marker[1])
            continue
        if not wanted:
            continue
        macro = re.match(r"#define (\w+)(?: (.*))?$", line)
        if macro:
            macros[macro[1]] = TOKEN.findall(macro[2] or "")
        elif re.match(r"#undef (\w+)", line):
            macros.pop(line.split()[1], None)
        elif line.startswith("#pragma pack"):
            pack = re.fullmatch(r"#pragma pack\((?:(push), ?1|(pop))\)", line)
            if not pack:
                sys.exit(f"odin_c_bindings: `{line}` is not supported")
            code.append(f"_Pragma_pack {pack[1] or pack[2]}")
        elif not line.startswith("#"):
            code.append(line)
    return "\n".join(code), macros, files


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--package", required=True, help="name of the Odin package")
    parser.add_argument("--header", required=True, help="header that includes all others")
    parser.add_argument("--prefix", action="append", required=True, help="part of the path of the library's headers")
    parser.add_argument("--depfile", type=Path, help="file for the names of the headers that were read")
    parser.add_argument("output", type=Path)
    parser.add_argument("compiler", nargs="+", help="C compiler with its arguments")
    args = parser.parse_args()

    source, macros, files = preprocess(args.compiler, args.header, args.prefix)
    translator = Translator()
    translator.translate(source, macros)
    lines = [f"// Generated by sys/odin_c_bindings.py from {args.header}", f"package {args.package}", ""]
    used = set(re.findall(r"\w+", " ".join([*translator.types.values(), *translator.functions.values()])))
    lines += [f"{name} :: {kind}" for name, kind in BASIC.items() if name in used and name != kind and " " not in name]
    lines += [f"{name} :: {kind}" for name, kind in translator.types.items()]
    lines += [f"{name} :: {value}" for name, value in translator.constants.items() if name not in translator.types]
    lines += ["", '@(default_calling_convention = "c")', "foreign {"]
    lines += [f"\t{name} :: {kind} ---" for name, kind in translator.functions.items()]
    lines += ["}", ""]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines))
    if args.depfile:
        args.depfile.write_text(f"{args.output}: {' '.join(sorted(files))}\n")


if __name__ == "__main__":
    main()
