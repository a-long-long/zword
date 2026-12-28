// theme-lint: 0
//! Small expressions over the registers observed at a stop, shared by the
//! Debug panel's breakpoint conditions and variable watch list.
//!
//! The syntax is a subset of C: register names (looked up in the registers
//! the engine reported, case-insensitively), hexadecimal (`0x…`), binary
//! (`0b…`) and decimal literals, parentheses, unary `- ~ ! +`, the binary
//! `* / % + - << >> & ^ |`, and the comparisons `== != < <= > >=`. All
//! arithmetic is on 64-bit unsigned values with wrapping; every value is
//! observed from the process, never inferred.

/// Evaluate `expression` against `registers` (name/value pairs as the
/// engine reports them). A comparison yields 1 (true) or 0 (false).
pub fn evaluate(expression: &str, registers: &[(String, String)]) -> Result<u64, String> {
    let expr = parse(expression)?;
    eval(&expr, registers)
}

/// Check the syntax of `expression` without evaluating it.
pub fn check(expression: &str) -> Result<(), String> {
    parse(expression).map(|_| ())
}

/// Format a value for display: hexadecimal first, then decimal when it
/// differs from the hexadecimal reading.
pub fn formatted(value: u64) -> String {
    if value >= 10 {
        format!("0x{value:x} ({value})")
    } else {
        format!("0x{value:x}")
    }
}

fn parse(expression: &str) -> Result<Expr, String> {
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return Err("empty expression".into());
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.comparison()?;
    if parser.peek().is_some() {
        return Err(format!("unexpected token {}", parser.describe()));
    }
    Ok(expr)
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Number(u64),
    Name(String),
    Op(&'static str),
    LeftParen,
    RightParen,
}

fn tokenize(text: &str) -> Result<Vec<Token>, String> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            if bytes[i] == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') {
                i += 2;
                let digits = i;
                while i < bytes.len() && (bytes[i] as char).is_ascii_hexdigit() {
                    i += 1;
                }
                if i == digits {
                    return Err(format!(
                        "missing hexadecimal digits in `{}`",
                        &text[start..]
                    ));
                }
                let value = u64::from_str_radix(&text[digits..i], 16)
                    .map_err(|_| format!("number out of range: `{}`", &text[start..i]))?;
                tokens.push(Token::Number(value));
            } else if bytes[i] == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'b' | b'B')
            {
                i += 2;
                let digits = i;
                while i < bytes.len() && matches!(bytes[i], b'0' | b'1') {
                    i += 1;
                }
                if i == digits {
                    return Err(format!("missing binary digits in `{}`", &text[start..]));
                }
                let value = u64::from_str_radix(&text[digits..i], 2)
                    .map_err(|_| format!("number out of range: `{}`", &text[start..i]))?;
                tokens.push(Token::Number(value));
            } else {
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                let value = text[start..i]
                    .parse::<u64>()
                    .map_err(|_| format!("number out of range: `{}`", &text[start..i]))?;
                tokens.push(Token::Number(value));
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            tokens.push(Token::Name(text[start..i].to_ascii_lowercase()));
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::LeftParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RightParen);
                i += 1;
            }
            '=' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Op("=="));
                i += 2;
            }
            '!' if bytes.get(i + 1) == Some(&b'=') => {
                tokens.push(Token::Op("!="));
                i += 2;
            }
            '<' => {
                if bytes.get(i + 1) == Some(&b'<') {
                    tokens.push(Token::Op("<<"));
                    i += 2;
                } else if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Op("<="));
                    i += 2;
                } else {
                    tokens.push(Token::Op("<"));
                    i += 1;
                }
            }
            '>' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    tokens.push(Token::Op(">>"));
                    i += 2;
                } else if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Op(">="));
                    i += 2;
                } else {
                    tokens.push(Token::Op(">"));
                    i += 1;
                }
            }
            '+' => {
                tokens.push(Token::Op("+"));
                i += 1;
            }
            '-' => {
                tokens.push(Token::Op("-"));
                i += 1;
            }
            '*' => {
                tokens.push(Token::Op("*"));
                i += 1;
            }
            '/' => {
                tokens.push(Token::Op("/"));
                i += 1;
            }
            '%' => {
                tokens.push(Token::Op("%"));
                i += 1;
            }
            '&' => {
                tokens.push(Token::Op("&"));
                i += 1;
            }
            '|' => {
                tokens.push(Token::Op("|"));
                i += 1;
            }
            '^' => {
                tokens.push(Token::Op("^"));
                i += 1;
            }
            '~' => {
                tokens.push(Token::Op("~"));
                i += 1;
            }
            '!' => {
                tokens.push(Token::Op("!"));
                i += 1;
            }
            other => return Err(format!("unexpected character `{other}`")),
        }
    }
    Ok(tokens)
}

#[derive(Debug, Clone)]
enum Expr {
    Number(u64),
    Name(String),
    Unary(&'static str, Box<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn describe(&self) -> String {
        match self.peek() {
            Some(Token::Number(value)) => format!("number {value}"),
            Some(Token::Name(name)) => format!("`{name}`"),
            Some(Token::Op(op)) => format!("operator `{op}`"),
            Some(Token::LeftParen) => "`(`".into(),
            Some(Token::RightParen) => "`)`".into(),
            None => "end of expression".into(),
        }
    }

    fn eat_op(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(Token::Op(found)) if *found == op) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_right_paren(&mut self) -> Result<(), String> {
        match self.next() {
            Some(Token::RightParen) => Ok(()),
            _ => Err(format!("expected `)` before {}", self.describe())),
        }
    }

    fn comparison(&mut self) -> Result<Expr, String> {
        let mut left = self.bit_or()?;
        loop {
            let op = match self.peek() {
                Some(Token::Op(op)) if matches!(*op, "==" | "!=" | "<" | "<=" | ">" | ">=") => *op,
                _ => break,
            };
            self.pos += 1;
            let right = self.bit_or()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bit_or(&mut self) -> Result<Expr, String> {
        let mut left = self.bit_xor()?;
        while self.eat_op("|") {
            let right = self.bit_xor()?;
            left = Expr::Binary("|", Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bit_xor(&mut self) -> Result<Expr, String> {
        let mut left = self.bit_and()?;
        while self.eat_op("^") {
            let right = self.bit_and()?;
            left = Expr::Binary("^", Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn bit_and(&mut self) -> Result<Expr, String> {
        let mut left = self.shift()?;
        while self.eat_op("&") {
            let right = self.shift()?;
            left = Expr::Binary("&", Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn shift(&mut self) -> Result<Expr, String> {
        let mut left = self.additive()?;
        loop {
            let op = match self.peek() {
                Some(Token::Op(op)) if matches!(*op, "<<" | ">>") => *op,
                _ => break,
            };
            self.pos += 1;
            let right = self.additive()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn additive(&mut self) -> Result<Expr, String> {
        let mut left = self.multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Token::Op(op)) if matches!(*op, "+" | "-") => *op,
                _ => break,
            };
            self.pos += 1;
            let right = self.multiplicative()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn multiplicative(&mut self) -> Result<Expr, String> {
        let mut left = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Op(op)) if matches!(*op, "*" | "/" | "%") => *op,
                _ => break,
            };
            self.pos += 1;
            let right = self.unary()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if let Some(Token::Op(op)) = self.peek()
            && matches!(*op, "-" | "~" | "!" | "+")
        {
            let op = *op;
            self.pos += 1;
            let operand = self.unary()?;
            return Ok(Expr::Unary(op, Box::new(operand)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(Token::Number(value)) => {
                let value = *value;
                self.pos += 1;
                Ok(Expr::Number(value))
            }
            Some(Token::Name(name)) => {
                let name = name.clone();
                self.pos += 1;
                Ok(Expr::Name(name))
            }
            Some(Token::LeftParen) => {
                self.pos += 1;
                let expr = self.comparison()?;
                self.expect_right_paren()?;
                Ok(expr)
            }
            _ => Err(format!("expected a value before {}", self.describe())),
        }
    }
}

fn eval(expr: &Expr, registers: &[(String, String)]) -> Result<u64, String> {
    match expr {
        Expr::Number(value) => Ok(*value),
        Expr::Name(name) => register(name, registers),
        Expr::Unary(op, operand) => {
            let value = eval(operand, registers)?;
            Ok(match *op {
                "-" => value.wrapping_neg(),
                "~" => !value,
                "!" => u64::from(value == 0),
                _ => value,
            })
        }
        Expr::Binary(op, left, right) => {
            let a = eval(left, registers)?;
            let b = eval(right, registers)?;
            Ok(match *op {
                "+" => a.wrapping_add(b),
                "-" => a.wrapping_sub(b),
                "*" => a.wrapping_mul(b),
                "/" => {
                    if b == 0 {
                        return Err("division by zero".into());
                    }
                    a / b
                }
                "%" => {
                    if b == 0 {
                        return Err("division by zero".into());
                    }
                    a % b
                }
                "<<" => {
                    if b >= 64 {
                        return Err("shift count is 64 or more".into());
                    }
                    a << b
                }
                ">>" => {
                    if b >= 64 {
                        return Err("shift count is 64 or more".into());
                    }
                    a >> b
                }
                "&" => a & b,
                "|" => a | b,
                "^" => a ^ b,
                "==" => u64::from(a == b),
                "!=" => u64::from(a != b),
                "<" => u64::from(a < b),
                "<=" => u64::from(a <= b),
                ">" => u64::from(a > b),
                ">=" => u64::from(a >= b),
                _ => unreachable!("parser only produces known operators"),
            })
        }
    }
}

fn register(name: &str, registers: &[(String, String)]) -> Result<u64, String> {
    let Some((_, value)) = registers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    else {
        return Err(format!("unknown register `{name}`"));
    };
    let text = value.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map(|rest| (rest, 16))
        .unwrap_or((text, 10));
    if digits.0.is_empty() {
        return Err(format!("register `{name}` has no value"));
    }
    u64::from_str_radix(digits.0, digits.1)
        .map_err(|_| format!("register `{name}` has an unreadable value `{value}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs() -> Vec<(String, String)> {
        vec![
            ("rax".into(), "0x1234".into()),
            ("rip".into(), "0x1400014a4".into()),
            ("rcx".into(), "0x3".into()),
            ("eflags".into(), "0x202".into()),
        ]
    }

    fn eval_ok(expr: &str) -> u64 {
        evaluate(expr, &regs()).unwrap()
    }

    #[test]
    fn arithmetic_and_precedence_follow_c() {
        assert_eq!(eval_ok("1 + 2 * 3"), 7);
        assert_eq!(eval_ok("(1 + 2) * 3"), 9);
        assert_eq!(eval_ok("1 << 2 + 1"), 8);
        assert_eq!(eval_ok("10 - 4 - 3"), 3);
        assert_eq!(eval_ok("7 / 2"), 3);
        assert_eq!(eval_ok("7 % 3"), 1);
        assert_eq!(eval_ok("-1"), u64::MAX);
        assert_eq!(eval_ok("~0"), u64::MAX);
        assert_eq!(eval_ok("+5"), 5);
        assert_eq!(eval_ok("0xff & 0x0f | 0x30"), 0x3f);
        assert_eq!(eval_ok("0b1010 ^ 0b0011"), 0b1001);
        assert_eq!(eval_ok("1 << 63 >> 62"), 2);
        assert_eq!(eval_ok("!0"), 1);
        assert_eq!(eval_ok("!5"), 0);
    }

    #[test]
    fn register_names_are_case_insensitive_and_literals_work() {
        assert_eq!(eval_ok("rax == 0x1234"), 1);
        assert_eq!(eval_ok("RAX != 0x1234"), 0);
        assert_eq!(eval_ok("RIP >= 0x1400014a4"), 1);
        assert_eq!(eval_ok("rip < 0x1400014a4"), 0);
        assert_eq!(eval_ok("rcx == 3"), 1);
        assert_eq!(eval_ok("rax & 0xff"), 0x34);
        assert_eq!(eval_ok("rax & 0xff == 0x34"), 1);
    }

    #[test]
    fn errors_name_the_problem() {
        assert_eq!(evaluate("", &regs()).unwrap_err(), "empty expression");
        assert!(
            evaluate("rax ==", &regs())
                .unwrap_err()
                .contains("expected a value")
        );
        assert!(
            evaluate("(rax", &regs())
                .unwrap_err()
                .contains("expected `)`")
        );
        assert!(
            evaluate("rax rax", &regs())
                .unwrap_err()
                .contains("unexpected token")
        );
        assert!(
            evaluate("rax = 1", &regs())
                .unwrap_err()
                .contains("unexpected character `=`")
        );
        assert!(
            evaluate("rax / 0", &regs())
                .unwrap_err()
                .contains("division by zero")
        );
        assert!(
            evaluate("rax % 0", &regs())
                .unwrap_err()
                .contains("division by zero")
        );
        assert!(
            evaluate("1 << 64", &regs())
                .unwrap_err()
                .contains("shift count")
        );
        assert!(
            evaluate("rbx + 1", &regs())
                .unwrap_err()
                .contains("unknown register `rbx`")
        );
        assert!(
            evaluate("0x1ffffffffffffffff", &regs())
                .unwrap_err()
                .contains("number out of range")
        );
        assert!(
            evaluate("0x", &regs())
                .unwrap_err()
                .contains("missing hexadecimal digits")
        );
        assert!(
            evaluate("rax @ 1", &regs())
                .unwrap_err()
                .contains("unexpected character `@`")
        );

        let odd = vec![("rbx".to_string(), "not-a-number".to_string())];
        assert!(
            evaluate("rbx", &odd)
                .unwrap_err()
                .contains("unreadable value")
        );
        let empty = vec![("rbx".to_string(), String::new())];
        assert!(
            evaluate("rbx", &empty)
                .unwrap_err()
                .contains("has no value")
        );
    }

    #[test]
    fn check_accepts_syntax_without_registers() {
        assert!(check("rax == 0x1234 && rcx > 0").is_err());
        assert!(check("rax == 0x1234").is_ok());
        assert!(check("  ").is_err());
    }

    #[test]
    fn formatted_shows_hex_and_decimal() {
        assert_eq!(formatted(0), "0x0");
        assert_eq!(formatted(9), "0x9");
        assert_eq!(formatted(10), "0xa (10)");
        assert_eq!(formatted(0x1234), "0x1234 (4660)");
    }
}
