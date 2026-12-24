"""Bounded iterative lexer for GraphQL executable documents."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError, error_details

_NAME_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
_NAME_CONTINUE = _NAME_START + "0123456789"
_HEX_DIGITS = "0123456789abcdefABCDEF"
_PUNCTUATORS = "!$():=@[]{}|"


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    position: int
    line: int
    column: int


class Lexer:
    """One-pass GraphQL lexer with token and string-size caps."""

    def __init__(self, text: str, max_tokens: int, max_string_length: int) -> None:
        self.text = text
        self.length = len(text)
        self.max_tokens = max_tokens
        self.max_string_length = max_string_length
        self.index = 0
        self.line = 1
        self.column = 1
        self.token_count = 0

    def tokenize(self) -> Tuple[Token, ...]:
        for position, character in enumerate(self.text):
            codepoint = ord(character)
            if codepoint < 0x20 and character not in ("\t", "\n", "\r"):
                # Count CRLF as one line break, just as _consume_character does.
                line = 1 + self.text.count("\n", 0, position)
                line += self.text.count("\r", 0, position) - self.text.count("\r\n", 0, position)
                line_start = max(self.text.rfind("\n", 0, position), self.text.rfind("\r", 0, position))
                column = position - line_start
                raise self._error(
                    ERROR["MALFORMED_GRAPHQL"],
                    "GraphQL source contains a forbidden control character",
                    position,
                    line,
                    column,
                    character="U+%04X" % codepoint,
                )
        tokens = []
        while True:
            self._skip_ignored()
            if self.index >= self.length:
                tokens.append(Token("EOF", "", self.index, self.line, self.column))
                return tuple(tokens)
            start_position = self.index
            start_line = self.line
            start_column = self.column
            character = self.text[self.index]

            if character in _NAME_START:
                value = self._read_name()
                token = Token("NAME", value, start_position, start_line, start_column)
            elif character == ".":
                value = self._read_ellipsis()
                token = Token("ELLIPSIS", value, start_position, start_line, start_column)
            elif character == '"':
                value = self._read_string(start_position, start_line, start_column)
                token = Token("STRING", value, start_position, start_line, start_column)
            elif character == "-" or character in "0123456789":
                kind, value = self._read_number(start_position, start_line, start_column)
                token = Token(kind, value, start_position, start_line, start_column)
            elif character in _PUNCTUATORS:
                self._consume_character()
                token = Token("PUNCT", character, start_position, start_line, start_column)
            else:
                raise self._error(
                    ERROR["MALFORMED_GRAPHQL"],
                    "unexpected character in GraphQL source",
                    start_position,
                    start_line,
                    start_column,
                    character="U+%04X" % ord(character),
                )

            self.token_count += 1
            if self.token_count > self.max_tokens:
                raise self._error(
                    ERROR["MAX_TOKENS"],
                    "GraphQL input exceeds max_tokens",
                    start_position,
                    start_line,
                    start_column,
                    limit=self.max_tokens,
                )
            tokens.append(token)

    def _error(self, code: str, message: str, position: int, line: int, column: int, **extra: object) -> GqlCageError:
        return GqlCageError(code, message, error_details(position, line, column, **extra))

    def _current(self) -> str:
        if self.index >= self.length:
            return ""
        return self.text[self.index]

    def _current_is_digit(self) -> bool:
        return self.index < self.length and self.text[self.index] in "0123456789"

    def _consume_character(self) -> str:
        character = self.text[self.index]
        self.index += 1
        if character == "\r":
            if self.index < self.length and self.text[self.index] == "\n":
                self.index += 1
            self.line += 1
            self.column = 1
        elif character == "\n":
            self.line += 1
            self.column = 1
        else:
            self.column += 1
        return character

    def _skip_ignored(self) -> None:
        while self.index < self.length:
            character = self.text[self.index]
            if character in (" ", "\t", "\n", "\r", ",", "\ufeff"):
                self._consume_character()
                continue
            if character == "#":
                while self.index < self.length and self.text[self.index] not in ("\n", "\r"):
                    self._consume_character()
                continue
            return

    def _read_name(self) -> str:
        start = self.index
        self._consume_character()
        while self.index < self.length and self.text[self.index] in _NAME_CONTINUE:
            self._consume_character()
        return self.text[start:self.index]

    def _read_ellipsis(self) -> str:
        position = self.index
        line = self.line
        column = self.column
        if self.text.startswith("...", self.index):
            self._consume_character()
            self._consume_character()
            self._consume_character()
            return "..."
        raise self._error(ERROR["MALFORMED_GRAPHQL"], "a dot must be part of an ellipsis", position, line, column)

    def _read_number(self, position: int, line: int, column: int) -> Tuple[str, str]:
        start = self.index
        if self._current() == "-":
            self._consume_character()
        if not self._current_is_digit():
            raise self._error(ERROR["INVALID_NUMBER"], "number is missing digits", position, line, column)
        if self._current() == "0":
            self._consume_character()
            if self._current_is_digit():
                raise self._error(ERROR["INVALID_NUMBER"], "number has a leading zero", position, line, column)
        else:
            while self._current_is_digit():
                self._consume_character()

        is_float = False
        if self._current() == ".":
            is_float = True
            self._consume_character()
            if not self._current_is_digit():
                raise self._error(ERROR["INVALID_NUMBER"], "float fraction is missing digits", position, line, column)
            while self._current_is_digit():
                self._consume_character()

        if self._current() in ("e", "E"):
            is_float = True
            self._consume_character()
            if self._current() in ("+", "-"):
                self._consume_character()
            if not self._current_is_digit():
                raise self._error(ERROR["INVALID_NUMBER"], "float exponent is missing digits", position, line, column)
            while self._current_is_digit():
                self._consume_character()

        trailing = self._current()
        if trailing and (trailing in _NAME_CONTINUE or trailing == "."):
            raise self._error(ERROR["INVALID_NUMBER"], "number is followed by an invalid character", position, line, column)
        return ("FLOAT" if is_float else "INT", self.text[start:self.index])

    def _read_string(self, position: int, line: int, column: int) -> str:
        if self.text.startswith('"""', self.index):
            return self._read_block_string(position, line, column)
        return self._read_regular_string(position, line, column)

    def _append_string_character(self, output: list, character: str, position: int, line: int, column: int) -> None:
        output.append(character)
        if len(output) > self.max_string_length:
            raise self._error(
                ERROR["MAX_STRING_LENGTH"],
                "string literal exceeds max_string_length",
                position,
                line,
                column,
                limit=self.max_string_length,
            )

    def _read_regular_string(self, position: int, line: int, column: int) -> str:
        output = []
        self._consume_character()
        while self.index < self.length:
            character = self._current()
            if character == '"':
                self._consume_character()
                return "".join(output)
            if character in ("\n", "\r"):
                raise self._error(ERROR["UNTERMINATED_STRING"], "string literal contains a line terminator", position, line, column)
            if character != "\\":
                self._consume_character()
                self._append_string_character(output, character, position, line, column)
                continue

            self._consume_character()
            if self.index >= self.length:
                raise self._error(ERROR["UNTERMINATED_STRING"], "string escape is not terminated", position, line, column)
            escape = self._current()
            simple = {
                '"': '"',
                "\\": "\\",
                "/": "/",
                "b": "\b",
                "f": "\f",
                "n": "\n",
                "r": "\r",
                "t": "\t",
            }
            if escape in simple:
                self._consume_character()
                self._append_string_character(output, simple[escape], position, line, column)
                continue
            if escape != "u":
                raise self._error(ERROR["INVALID_STRING_ESCAPE"], "string literal contains an invalid escape", position, line, column)
            self._consume_character()
            first_value, _first_fixed_width = self._read_unicode_escape_digits(position, line, column)
            if 0xD800 <= first_value <= 0xDBFF:
                if not self.text.startswith("\\u", self.index):
                    raise self._error(ERROR["INVALID_UNICODE"], "string escape has an unpaired high surrogate", position, line, column)
                self._consume_character()
                self._consume_character()
                second_value, second_fixed_width = self._read_unicode_escape_digits(position, line, column)
                if not second_fixed_width or not 0xDC00 <= second_value <= 0xDFFF:
                    raise self._error(ERROR["INVALID_UNICODE"], "string escape has an unpaired high surrogate", position, line, column)
                combined = 0x10000 + ((first_value - 0xD800) << 10) + (second_value - 0xDC00)
                self._append_string_character(output, chr(combined), position, line, column)
            elif 0xDC00 <= first_value <= 0xDFFF:
                raise self._error(ERROR["INVALID_UNICODE"], "string escape has an unpaired low surrogate", position, line, column)
            else:
                self._append_string_character(output, chr(first_value), position, line, column)
        raise self._error(ERROR["UNTERMINATED_STRING"], "string literal is not terminated", position, line, column)

    def _read_unicode_escape_digits(self, position: int, line: int, column: int) -> Tuple[int, bool]:
        if self._current() == "{":
            return self._read_variable_unicode_escape(position, line, column), False
        if self.index + 4 > self.length:
            raise self._error(ERROR["INVALID_STRING_ESCAPE"], "unicode escape is incomplete", position, line, column)
        digits = self.text[self.index:self.index + 4]
        if len(digits) != 4 or any(character not in _HEX_DIGITS for character in digits):
            raise self._error(ERROR["INVALID_STRING_ESCAPE"], "unicode escape must contain four hex digits", position, line, column)
        for _ in range(4):
            self._consume_character()
        return int(digits, 16), True

    def _read_variable_unicode_escape(self, position: int, line: int, column: int) -> int:
        self._consume_character()
        value = 0
        digits = 0
        while self.index < self.length and self._current() != "}":
            character = self._current()
            if character not in _HEX_DIGITS:
                raise self._error(ERROR["INVALID_STRING_ESCAPE"], "variable unicode escape must contain hex digits", position, line, column)
            value = value * 16 + int(character, 16)
            digits += 1
            self._consume_character()
            if value > 0x10FFFF:
                raise self._error(ERROR["INVALID_UNICODE"], "unicode escape is outside the Unicode scalar range", position, line, column)
        if not digits or self._current() != "}":
            raise self._error(ERROR["INVALID_STRING_ESCAPE"], "variable unicode escape is incomplete", position, line, column)
        self._consume_character()
        if 0xD800 <= value <= 0xDFFF:
            raise self._error(ERROR["INVALID_UNICODE"], "unicode escape must not be a surrogate", position, line, column)
        return value

    def _read_block_string(self, position: int, line: int, column: int) -> str:
        self._consume_character()
        self._consume_character()
        self._consume_character()
        raw = []
        while self.index < self.length:
            if self.text.startswith('"""', self.index):
                self._consume_character()
                self._consume_character()
                self._consume_character()
                value = _block_string_value("".join(raw))
                if len(value) > self.max_string_length:
                    raise self._error(
                        ERROR["MAX_STRING_LENGTH"],
                        "block string literal exceeds max_string_length",
                        position,
                        line,
                        column,
                        limit=self.max_string_length,
                    )
                return value
            if self.text.startswith('\\"""', self.index):
                self._consume_character()
                self._consume_character()
                self._consume_character()
                self._consume_character()
                raw.append('"""')
                if len(raw) > self.max_string_length:
                    raise self._error(
                        ERROR["MAX_STRING_LENGTH"],
                        "block string literal exceeds max_string_length",
                        position,
                        line,
                        column,
                        limit=self.max_string_length,
                    )
                continue
            character = self._current()
            consumed = self._consume_character()
            if character == "\r":
                raw.append("\n")
            else:
                raw.append(consumed)
            if len(raw) > self.max_string_length:
                raise self._error(
                    ERROR["MAX_STRING_LENGTH"],
                    "block string literal exceeds max_string_length",
                    position,
                    line,
                    column,
                    limit=self.max_string_length,
                )
        raise self._error(ERROR["UNTERMINATED_STRING"], "block string literal is not terminated", position, line, column)


def _is_blank_block_line(line: str) -> bool:
    return all(character in (" ", "\t") for character in line)


def _block_string_value(raw: str) -> str:
    """Apply the GraphQL block-string indentation algorithm."""

    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    common_indent = None
    for line in lines[1:]:
        if _is_blank_block_line(line):
            continue
        indent = 0
        while indent < len(line) and line[indent] in (" ", "\t"):
            indent += 1
        if common_indent is None or indent < common_indent:
            common_indent = indent
    if common_indent:
        lines = [lines[0]] + [line[common_indent:] if len(line) >= common_indent else "" for line in lines[1:]]
    while lines and _is_blank_block_line(lines[0]):
        lines.pop(0)
    while lines and _is_blank_block_line(lines[-1]):
        lines.pop()
    return "\n".join(lines)


def tokenize_graphql(text: str, max_tokens: int, max_string_length: int) -> Tuple[Token, ...]:
    """Tokenize GraphQL source without recursion."""

    return Lexer(text, max_tokens, max_string_length).tokenize()
