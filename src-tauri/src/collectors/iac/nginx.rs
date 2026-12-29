//! nginx configuration: what it forwards to, and risky settings.

use std::collections::HashMap;
use std::iter::Peekable;
use std::str::CharIndices;

use super::docker::Owners;
use super::graph::Endpoint;
use super::{Report, Source, rules};
use crate::types::NodeKind;

struct Directive { name: String, args: Vec<String>, line: usize, block: Vec<Directive> }

pub fn read<'a>(sources: impl Iterator<Item = &'a Source>, owners: &Owners, report: &mut Report) {
    let mut files = Vec::new();
    for source in sources {
        if let Some(directives) = report.parsed(&source.path, parse(&source.text)) { files.push((source, directives)); }
    }

    // An upstream in nginx.conf may be used by a server in conf.d.
    let mut upstreams: HashMap<&str, Vec<&str>> = HashMap::new();
    for (_, directives) in &files {
        walk(directives, &mut |d| if let ("upstream", Some(name)) = (d.name.as_str(), d.args.first()) {
            let servers = d.block.iter().filter(|s| s.name == "server").filter_map(|s| s.args.first());
            upstreams.entry(name).or_default().extend(servers.map(String::as_str));
        });
    }

    for (source, directives) in &files {
        let ids = nginx_nodes(source, owners, report);
        let mut variables: HashMap<&str, &str> = HashMap::new();
        walk(directives, &mut |d| if let ("set", [name, value]) = (d.name.as_str(), d.args.as_slice()) { variables.insert(name, value); });

        walk(directives, &mut |d| {
            let first = d.args.first().map_or("", String::as_str);
            let is_on = first == "on";
            let place = format!("line {}", d.line);
            let path = &source.path;
            match d.name.as_str() {
                "ssl_protocols" if d.args.iter().any(|a| matches!(a.as_str(), "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1")) => {
                    report.findings.add(&rules::NGINX_OLD_TLS, path, format!("{place}: ssl_protocols {}", d.args.join(" ")));
                }
                "autoindex" if is_on => report.findings.add(&rules::NGINX_AUTOINDEX, path, place),
                "server_tokens" if is_on => report.findings.add(&rules::NGINX_VERSION, path, place),
                "server_name" => for name in d.args.iter().filter(|a| *a != "_") {
                    for id in &ids { report.graph.detail(id, format!("server_name: {name}")); }
                },
                "proxy_pass" | "fastcgi_pass" | "uwsgi_pass" | "grpc_pass" | "scgi_pass" => {
                    for to in targets(d, &upstreams, &variables) {
                        for id in &ids { report.graph.link(id, to.clone(), path); }
                    }
                }
                _ => {}
            }
        });
    }
}

/// The components that run this file: the ones that mount or copy it, else the only nginx there is.
fn nginx_nodes(source: &Source, owners: &Owners, report: &mut Report) -> Vec<String> {
    let mounted = std::iter::successors(Some(source.path.as_str()), |p| (!p.is_empty()).then(|| super::dir_of(p)))
        .take_while(|p| !p.is_empty())
        .find_map(|p| owners.get(p))
        // The folder of an nginx.conf may be the build context of the application next to it.
        .map(|ids| ids.iter().filter(|id| report.graph.get(id).is_some_and(|n| n.kind == NodeKind::Proxy)).cloned().collect::<Vec<_>>())
        .filter(|ids| !ids.is_empty());
    let ids = mounted.unwrap_or_else(|| {
        let mut proxies = report.graph.nodes().iter().filter(|n| n.details.iter().any(|d| d.contains("image: ") && d.contains("nginx")));
        match (proxies.next(), proxies.next()) {
            (Some(only), None) => vec![only.id.clone()],
            _ => vec!["nginx".into()],
        }
    });
    for id in &ids { report.graph.node(id, NodeKind::Proxy, &source.path); }
    ids
}

fn targets(d: &Directive, upstreams: &HashMap<&str, Vec<&str>>, variables: &HashMap<&str, &str>) -> Vec<Endpoint> {
    let Some(target) = d.args.first() else { return Vec::new() };
    let mut target = target.clone();
    // `set $backend web:3000; proxy_pass http://$backend;` makes nginx look the name up again.
    for (name, value) in variables { target = target.replace(name, value); }
    let (scheme, rest) = target.rsplit_once("://").unwrap_or((d.name.trim_end_matches("_pass"), &target));
    let scheme = scheme.rsplit("://").next().unwrap_or(scheme);
    let address = rest.split('/').next().unwrap_or(rest);
    let name = address.split(':').next().unwrap_or(address);
    let addresses = upstreams.get(address).or_else(|| upstreams.get(name)).cloned().unwrap_or_else(|| vec![address]);
    addresses
        .into_iter()
        .filter(|a| !a.starts_with("unix:"))
        .flat_map(|a| super::graph::endpoints(&format!("{scheme}://{a}")))
        .collect()
}

fn walk<'a>(directives: &'a [Directive], visit: &mut impl FnMut(&'a Directive)) {
    for d in directives {
        visit(d);
        walk(&d.block, visit);
    }
}

fn parse(text: &str) -> Result<Vec<Directive>, String> {
    let mut lexer = Lexer { chars: text.char_indices().peekable(), text, line: 1 };
    let directives = block(&mut lexer, 0)?;
    Ok(directives)
}

fn block(lexer: &mut Lexer, depth: usize) -> Result<Vec<Directive>, String> {
    if depth > 32 { return Err(format!("line {}: blocks are nested too deeply", lexer.line)); }
    let mut directives = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut line = lexer.line;
    loop {
        let token = lexer.next()?;
        if words.is_empty() { line = lexer.line; }
        let mut finish = |words: &mut Vec<String>, block| {
            let mut words = std::mem::take(words).into_iter();
            if let Some(name) = words.next() { directives.push(Directive { name, args: words.collect(), line, block }); }
        };
        match token {
            Token::Word(word) => words.push(word),
            Token::End => finish(&mut words, Vec::new()),
            Token::Open if words.first().is_some_and(|w| w.ends_with("_by_lua_block")) => {
                lexer.skip_lua()?;
                words.clear();
            }
            Token::Open => {
                let inner = block(lexer, depth + 1)?;
                finish(&mut words, inner);
            }
            Token::Close if depth > 0 && words.is_empty() => return Ok(directives),
            Token::Eof if depth == 0 && words.is_empty() => return Ok(directives),
            Token::Close => return Err(format!("line {}: unexpected }} or missing ;", lexer.line)),
            Token::Eof => return Err(format!("line {}: the file ends inside a block, or a ; is missing", lexer.line)),
        }
    }
}

enum Token { Word(String), End, Open, Close, Eof }

struct Lexer<'a> { chars: Peekable<CharIndices<'a>>, text: &'a str, line: usize }

impl Lexer<'_> {
    fn bump(&mut self) -> Option<char> {
        let (_, c) = self.chars.next()?;
        self.line += usize::from(c == '\n');
        Some(c)
    }

    fn next(&mut self) -> Result<Token, String> {
        loop {
            let Some(&(start, c)) = self.chars.peek() else { return Ok(Token::Eof) };
            match c {
                c if c.is_whitespace() => { self.bump(); }
                '#' => while self.chars.peek().is_some_and(|(_, c)| *c != '\n') { self.bump(); },
                ';' => { self.bump(); return Ok(Token::End); }
                '{' => { self.bump(); return Ok(Token::Open); }
                '}' => { self.bump(); return Ok(Token::Close); }
                '"' | '\'' => return self.quoted(c).map(Token::Word),
                _ => return Ok(Token::Word(self.word(start))),
            }
        }
    }

    fn quoted(&mut self, quote: char) -> Result<String, String> {
        let line = self.line;
        self.bump();
        let mut word = String::new();
        while let Some(c) = self.bump() {
            match c {
                '\\' => { word.push(c); word.extend(self.bump()); }
                c if c == quote => return Ok(word),
                c => word.push(c),
            }
        }
        Err(format!("line {line}: unclosed quote"))
    }

    /// Braces belong to the word in `${name}` and in a regex such as `\d{4}`.
    fn word(&mut self, start: usize) -> String {
        let mut previous = ' ';
        let mut in_variable = false;
        while let Some(&(at, c)) = self.chars.peek() {
            let ends = match c {
                '{' if previous == '$' => { in_variable = true; false }
                '}' if in_variable => { in_variable = false; false }
                c => c.is_whitespace() || ((c == ';' || c == '{' || c == '}') && previous != '\\'),
            };
            if ends { return self.text[start..at].to_owned(); }
            previous = c;
            self.bump();
        }
        self.text[start..].to_owned()
    }

    fn skip_lua(&mut self) -> Result<(), String> {
        let mut depth = 1;
        while depth > 0 {
            match self.bump() {
                Some('{') => depth += 1,
                Some('}') => depth -= 1,
                Some(_) => {}
                None => return Err(format!("line {}: unclosed Lua block", self.line)),
            }
        }
        Ok(())
    }
}
