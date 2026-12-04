use std::{io, iter::Peekable, str::Chars};

use serde_json::{Map, Value};

const MAX_UNSIGNED: u64 = 9_007_199_254_740_991;
const MAX_DEPTH: usize = 32;

pub(in super::super) fn parse(input: &str) -> io::Result<Value> {
    let mut tokens = Tokens(input.chars().peekable());
    let value = tokens.value(0)?;
    if !value.is_object() {
        return Err(invalid("expected a JSON object"));
    }
    if tokens.peek().is_some() {
        return Err(invalid("trailing JSON input"));
    }
    Ok(value)
}

struct Tokens<'a>(Peekable<Chars<'a>>);

impl Tokens<'_> {
    fn peek(&mut self) -> Option<char> {
        while matches!(self.0.peek(), Some(' ' | '\t' | '\r' | '\n')) {
            self.0.next();
        }
        self.0.peek().copied()
    }

    fn take(&mut self, token: char) -> bool {
        self.peek() == Some(token) && self.0.next().is_some()
    }

    fn value(&mut self, depth: usize) -> io::Result<Value> {
        match self.peek() {
            Some('{' | '[') if depth >= MAX_DEPTH => Err(invalid("fixture nesting limit")),
            Some('{') => {
                self.0.next();
                self.object(depth + 1)
            }
            Some('[') => {
                self.0.next();
                self.array(depth + 1)
            }
            Some('"') => self.string().map(Value::String),
            Some('0'..='9') => self.integer().map(Value::from),
            Some('t') => self.literal("true", Value::Bool(true)),
            Some('f') => self.literal("false", Value::Bool(false)),
            Some('n') => self.literal("null", Value::Null),
            _ => Err(invalid("invalid value in fixture payload")),
        }
    }

    fn object(&mut self, depth: usize) -> io::Result<Value> {
        let mut map = Map::new();
        if self.take('}') {
            return Ok(Value::Object(map));
        }
        loop {
            if self.peek() != Some('"') {
                return Err(invalid("expected object key"));
            }
            let key = self.string()?;
            if !self.take(':') {
                return Err(invalid("expected colon after object key"));
            }
            if map.insert(key, self.value(depth)?).is_some() {
                return Err(invalid("duplicate decoded object member"));
            }
            if self.take('}') {
                return Ok(Value::Object(map));
            }
            if !self.take(',') {
                return Err(invalid("expected object separator"));
            }
        }
    }

    fn array(&mut self, depth: usize) -> io::Result<Value> {
        let mut items = Vec::new();
        if self.take(']') {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth)?);
            if self.take(']') {
                return Ok(Value::Array(items));
            }
            if !self.take(',') {
                return Err(invalid("expected array separator"));
            }
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> io::Result<Value> {
        if word
            .chars()
            .all(|character| self.0.next() == Some(character))
        {
            Ok(value)
        } else {
            Err(invalid("invalid JSON literal"))
        }
    }

    fn integer(&mut self) -> io::Result<u64> {
        let first = self
            .0
            .next()
            .and_then(|c| c.to_digit(10))
            .ok_or_else(|| invalid("missing digit"))?;
        let mut number = u64::from(first);
        while let Some(digit) = self.0.peek().and_then(|c| c.to_digit(10)) {
            if first == 0 {
                return Err(invalid("leading zero in an integer token"));
            }
            self.0.next();
            number = number * 10 + u64::from(digit);
            if number > MAX_UNSIGNED {
                return Err(invalid("integer exceeds the fixture unsigned limit"));
            }
        }
        if matches!(self.0.peek(), Some('.' | 'e' | 'E')) {
            return Err(invalid("non-integer token"));
        }
        Ok(number)
    }

    fn string(&mut self) -> io::Result<String> {
        self.0.next(); // Opening quote.
        let mut text = String::new();
        loop {
            match self.0.next() {
                Some('"') => return Ok(text),
                Some('\\') => text.push(self.escape()?),
                Some(character) if character >= '\u{20}' => text.push(character),
                _ => return Err(invalid("unescaped control or unterminated JSON string")),
            }
        }
    }

    fn escape(&mut self) -> io::Result<char> {
        match self.0.next() {
            Some(character @ ('"' | '\\' | '/')) => Ok(character),
            Some('b') => Ok('\u{08}'),
            Some('f') => Ok('\u{0c}'),
            Some('n') => Ok('\n'),
            Some('r') => Ok('\r'),
            Some('t') => Ok('\t'),
            Some('u') => self.unicode(),
            _ => Err(invalid("invalid JSON escape")),
        }
    }

    fn unicode(&mut self) -> io::Result<char> {
        let first = self.hex_quad()?;
        if !(0xd800..=0xdbff).contains(&first) {
            return char::from_u32(first).ok_or_else(|| invalid("invalid Unicode escape"));
        }
        if self.0.next() != Some('\\') || self.0.next() != Some('u') {
            return Err(invalid("missing low surrogate in JSON escape"));
        }
        let second = self.hex_quad()?;
        if !(0xdc00..=0xdfff).contains(&second) {
            return Err(invalid("invalid low surrogate in JSON escape"));
        }
        let scalar = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
        char::from_u32(scalar).ok_or_else(|| invalid("invalid Unicode scalar"))
    }

    fn hex_quad(&mut self) -> io::Result<u32> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = self
                .0
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| invalid("invalid hex escape"))?;
            value = (value << 4) | digit;
        }
        Ok(value)
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
