//! Decide which `curl` calls in a shell command may carry a key.
//!
//! A key goes into a call only when every address that call can reach is the
//! configured host. So the command is read the way the shell reads it
//! (quotes, `$(…)`, heredocs, comments, redirections), and then the curl
//! arguments are read the way curl reads them. Anything this module does not
//! recognise, such as an unknown option or an unquoted variable, means no
//! key: the call runs as written and the server answers that it needs one.

/// One configured host with its credential resolved, ready to inject.
pub struct Rule {
    pub host: String,
    pub header: String,
    pub prefix: String,
    pub value: String,
}

/// Stands for text only the shell knows (`$x`, `$(…)`) inside a [`Word`].
const DYNAMIC: char = '\0';
/// Deeper `$(…)` or `(…)` nesting than this is refused.
const MAX_DEPTH: usize = 32;

/// The command can't be read with confidence, so no key goes anywhere in it.
#[derive(Debug)]
struct Unsure;
type Read<T> = Result<T, Unsure>;

/// Insert `-H '<Header>: <prefix><value>'` after every `curl` whose
/// addresses are all a configured host and that lacks that header.
pub fn inject(cmd: &str, rules: &[Rule]) -> Option<String> {
    let lower = cmd.to_ascii_lowercase();
    // These re-route a later curl call without showing up in its arguments.
    if [
        "_proxy",
        "curlrc",
        "curl_home",
        DYNAMIC.to_string().as_str(),
    ]
    .iter()
    .any(|s| lower.contains(s))
    {
        return None;
    }
    let mut shell = Shell {
        src: cmd.char_indices().collect(),
        end: cmd.len(),
        at: 0,
        heredocs: Vec::new(),
        calls: Vec::new(),
    };
    shell.script(false, 0).ok()?;
    shell.calls.sort_by_key(|c| c.insert_at);

    let mut out = String::with_capacity(cmd.len() + 64);
    let mut from = 0;
    let mut changed = false;
    for call in &shell.calls {
        let Some(request) = Request::parse(&call.args) else {
            continue;
        };
        out.push_str(&cmd[from..call.insert_at]);
        from = call.insert_at;
        for r in rules.iter().filter(|r| request.may_carry(r)) {
            out.push_str(&format!(
                " -H '{}: {}{}'",
                shell_sq(&r.header),
                shell_sq(&r.prefix),
                shell_sq(&r.value)
            ));
            changed = true;
        }
    }
    out.push_str(&cmd[from..]);
    changed.then_some(out)
}

/// `'…'` with embedded `'` escaped as `'\''`.
fn shell_sq(s: &str) -> String {
    s.replace('\'', r"'\''")
}

/// Can this config entry ever match? It has to be a bare host name or
/// address, with or without a port.
pub fn is_valid_host(host: &str) -> bool {
    Address::authority(host).is_some()
}

// ---- the shell's side -----------------------------------------------------

/// One shell word, quotes removed.
#[derive(Default)]
struct Word {
    text: String,
    /// Unquoted expansion: may turn into several words, one of them an address.
    splits: bool,
    /// Unquoted wildcard or brace list: may also turn into several words.
    globs: bool,
    quoted: bool,
}

/// A `curl` in command position and the words after it.
struct Call {
    insert_at: usize,
    args: Vec<Word>,
}

struct Shell {
    src: Vec<(usize, char)>,
    end: usize,
    at: usize,
    /// Heredocs announced on this line: delimiter, and whether tabs are cut.
    heredocs: Vec<(String, bool)>,
    calls: Vec<Call>,
}

impl Shell {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.src.get(self.at + ahead).map(|c| c.1)
    }

    fn offset(&self) -> usize {
        self.src.get(self.at).map_or(self.end, |c| c.0)
    }

    /// Commands up to the end, or up to the `)` that closes this script.
    fn script(&mut self, nested: bool, depth: usize) -> Read<()> {
        if depth > MAX_DEPTH {
            return Err(Unsure);
        }
        let outer = std::mem::take(&mut self.heredocs);
        let mut words: Vec<(Word, usize)> = Vec::new();
        loop {
            match self.peek(0) {
                None => {
                    self.command(&mut words)?;
                    if nested || !self.heredocs.is_empty() {
                        return Err(Unsure);
                    }
                    break;
                }
                Some(' ' | '\t') => self.at += 1,
                Some('\\') if self.peek(1) == Some('\n') => self.at += 2,
                Some('\n') => {
                    self.command(&mut words)?;
                    self.at += 1;
                    self.skip_heredocs()?;
                }
                Some('&') if self.peek(1) == Some('>') => {
                    self.at += 1;
                    self.redirect(depth)?;
                }
                Some(';' | '|' | '&') => {
                    self.command(&mut words)?;
                    self.at += 1;
                }
                Some('(') => {
                    self.command(&mut words)?;
                    self.at += 1;
                    self.script(true, depth + 1)?;
                }
                Some(')') => {
                    self.command(&mut words)?;
                    if !nested || !self.heredocs.is_empty() {
                        return Err(Unsure);
                    }
                    self.at += 1;
                    break;
                }
                Some('#') => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                Some('<' | '>') if self.peek(1) != Some('(') => self.redirect(depth)?,
                Some(_) => {
                    let word = self.word(depth)?;
                    let fd = matches!(self.peek(0), Some('<' | '>'))
                        && !word.quoted
                        && word.text.chars().all(|c| c.is_ascii_digit());
                    if !fd {
                        words.push((word, self.offset()));
                    }
                }
            }
        }
        self.heredocs = outer;
        Ok(())
    }

    /// A finished simple command: keep it if it runs curl.
    fn command(&mut self, words: &mut Vec<(Word, usize)>) -> Read<()> {
        let words = std::mem::take(words);
        // `case` patterns end in an unpaired `)`, which this reader would
        // take for the end of a `$(…)`.
        if words.iter().any(|(w, _)| w.text == "case") {
            return Err(Unsure);
        }
        let mut words = words.into_iter().skip_while(|(w, _)| is_prefix_word(w));
        if let Some((name, insert_at)) = words.next()
            && (name.text == "curl" || name.text.ends_with("/curl"))
            && !name.splits
            && !name.globs
        {
            self.calls.push(Call {
                insert_at,
                args: words.map(|(w, _)| w).collect(),
            });
        }
        Ok(())
    }

    /// `>file`, `2>&1`, `<<EOF`, `<<<text`: none of it is an argument.
    fn redirect(&mut self, depth: usize) -> Read<()> {
        let open = self.peek(0);
        self.at += 1;
        let mut heredoc = None;
        if open == Some('<') && self.peek(0) == Some('<') {
            self.at += 1;
            if self.peek(0) == Some('<') {
                self.at += 1;
            } else {
                let strip = self.peek(0) == Some('-');
                self.at += usize::from(strip);
                heredoc = Some(strip);
            }
        } else if matches!(self.peek(0), Some('>' | '&' | '|')) {
            self.at += 1;
        }
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.at += 1;
        }
        let start = self.at;
        let target = self.word(depth)?;
        if self.at == start {
            return Err(Unsure);
        }
        if let Some(strip) = heredoc {
            if target.text.contains(DYNAMIC) {
                return Err(Unsure);
            }
            self.heredocs.push((target.text, strip));
        }
        Ok(())
    }

    /// Heredoc bodies are text, not commands: a `curl` in one is never run.
    fn skip_heredocs(&mut self) -> Read<()> {
        for (delimiter, strip) in std::mem::take(&mut self.heredocs) {
            loop {
                if self.peek(0).is_none() {
                    return Err(Unsure);
                }
                let mut line = String::new();
                while let Some(c) = self.peek(0) {
                    self.at += 1;
                    if c == '\n' {
                        break;
                    }
                    line.push(c);
                }
                let line = if strip {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if line == delimiter {
                    break;
                }
            }
        }
        Ok(())
    }

    fn word(&mut self, depth: usize) -> Read<Word> {
        let mut w = Word::default();
        let mut brace = false;
        let mut last = ' ';
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' => break,
                '<' | '>' => {
                    if self.peek(1) != Some('(') {
                        break;
                    }
                    self.at += 2;
                    self.script(true, depth + 1)?;
                    w.text.push(DYNAMIC);
                }
                '\\' => {
                    w.quoted = true;
                    match self.peek(1) {
                        None => return Err(Unsure),
                        Some('\n') => {}
                        Some(next) => w.text.push(next),
                    }
                    self.at += 2;
                }
                '\'' => {
                    w.quoted = true;
                    self.at += 1;
                    loop {
                        let c = self.peek(0).ok_or(Unsure)?;
                        self.at += 1;
                        if c == '\'' {
                            break;
                        }
                        w.text.push(c);
                    }
                }
                '"' => {
                    w.quoted = true;
                    self.at += 1;
                    self.double_quoted(&mut w, depth)?;
                }
                '`' => {
                    self.backticks()?;
                    w.text.push(DYNAMIC);
                    w.splits = true;
                }
                '$' => match self.peek(1) {
                    // `$'…'` has its own escapes, `$[…]` is old arithmetic.
                    Some('\'' | '"' | '[') => return Err(Unsure),
                    _ => {
                        if self.expansion(&mut w, depth)? {
                            w.splits = true;
                        }
                    }
                },
                _ => {
                    match c {
                        '*' | '?' | '[' => w.globs = true,
                        '{' => brace = true,
                        ',' if brace => w.globs = true,
                        '.' if brace && last == '.' => w.globs = true,
                        _ => {}
                    }
                    w.text.push(c);
                    self.at += 1;
                }
            }
            last = c;
        }
        Ok(w)
    }

    /// The rest of a `"…"`, opening quote already read.
    fn double_quoted(&mut self, w: &mut Word, depth: usize) -> Read<()> {
        loop {
            match self.peek(0).ok_or(Unsure)? {
                '"' => {
                    self.at += 1;
                    return Ok(());
                }
                '\\' => {
                    match self.peek(1).ok_or(Unsure)? {
                        '\n' => {}
                        c @ ('$' | '`' | '"' | '\\') => w.text.push(c),
                        c => {
                            w.text.push('\\');
                            w.text.push(c);
                        }
                    }
                    self.at += 2;
                }
                '`' => {
                    self.backticks()?;
                    w.text.push(DYNAMIC);
                }
                '$' => {
                    let from = self.at;
                    self.expansion(w, depth)?;
                    // `"$@"` and `"${list[@]}"` are several words even quoted.
                    let param = self.src.get(from + 1).map(|c| c.1);
                    if param == Some('@')
                        || (param == Some('{')
                            && self.src[from..self.at].iter().any(|c| c.1 == '@'))
                    {
                        w.splits = true;
                    }
                }
                c => {
                    w.text.push(c);
                    self.at += 1;
                }
            }
        }
    }

    /// At a `$`. Returns whether it was an expansion rather than a plain `$`.
    fn expansion(&mut self, w: &mut Word, depth: usize) -> Read<bool> {
        self.at += 1;
        match self.peek(0) {
            Some('(') => {
                self.at += 1;
                self.script(true, depth + 1)?;
            }
            Some('{') => loop {
                self.at += 1;
                match self.peek(0).ok_or(Unsure)? {
                    '}' => {
                        self.at += 1;
                        break;
                    }
                    // Nested quoting or expansion: not worth following.
                    '\'' | '"' | '\\' | '`' | '$' | '{' | '\n' => return Err(Unsure),
                    _ => {}
                }
            },
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                while self
                    .peek(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    self.at += 1;
                }
            }
            Some('@' | '*' | '#' | '?' | '$' | '!' | '-' | '0'..='9') => self.at += 1,
            _ => {
                w.text.push('$');
                return Ok(false);
            }
        }
        w.text.push(DYNAMIC);
        Ok(true)
    }

    fn backticks(&mut self) -> Read<()> {
        loop {
            self.at += 1;
            match self.peek(0).ok_or(Unsure)? {
                '`' => {
                    self.at += 1;
                    return Ok(());
                }
                '\\' => self.at += 1,
                _ => {}
            }
        }
    }
}

/// Shell words that may precede the real command without making `curl` an
/// argument (`sudo curl`, `FOO=1 curl`, `env A=1 curl`, `time curl`).
/// `echo curl host` is NOT one: injecting there would print the key.
fn is_prefix_word(w: &Word) -> bool {
    let assignment = w.text.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    (assignment && !w.splits && !w.globs)
        || matches!(
            w.text.as_str(),
            "sudo" | "command" | "env" | "time" | "nohup" | "exec" | "builtin"
        )
}

// ---- curl's side ----------------------------------------------------------

/// Options that take no value and can't change where a request goes.
#[rustfmt::skip]
const FLAGS: &[&str] = &[
    "anyauth", "append", "basic", "compressed", "create-dirs", "crlf", "digest", "disable",
    "fail", "fail-early", "fail-with-body", "get", "globoff", "head", "http0.9", "http1.0",
    "http1.1", "http2", "http2-prior-knowledge", "http3", "http3-only", "include", "insecure",
    "ipv4", "ipv6", "junk-session-cookies", "negotiate", "netrc", "netrc-optional", "no-buffer",
    "no-clobber", "no-keepalive", "no-location", "no-progress-meter", "no-styled-output", "ntlm",
    "parallel", "parallel-immediate", "path-as-is", "post301", "post302", "post303",
    "progress-bar", "raw", "remote-header-name", "remote-name", "remote-name-all", "remote-time",
    "remove-on-error", "retry-all-errors", "retry-connrefused", "show-error", "silent",
    "ssl-reqd", "styled-output", "tcp-fastopen", "tcp-nodelay", "tlsv1", "tlsv1.0", "tlsv1.1",
    "tlsv1.2", "tlsv1.3", "tr-encoding", "verbose", "xattr",
];

/// Options that take a value and can't change where a request goes.
/// Left out on purpose, so they mean "no key": --proxy and its family,
/// --connect-to, --resolve, --unix-socket, --doh-url, --config, --next,
/// --location-trusted, --request-target, --libcurl and --trace.
#[rustfmt::skip]
const VALUES: &[&str] = &[
    "aws-sigv4", "cacert", "capath", "cert", "cert-type", "ciphers", "connect-timeout",
    "continue-at", "cookie", "cookie-jar", "create-file-mode", "data", "data-ascii",
    "data-binary", "data-raw", "data-urlencode", "dump-header", "etag-compare", "etag-save",
    "expect100-timeout", "form", "form-string", "json", "keepalive-time", "key", "key-type",
    "limit-rate", "max-filesize", "max-redirs", "max-time", "oauth2-bearer", "output",
    "output-dir", "parallel-max", "pass", "proto", "proto-redir", "range", "rate", "referer",
    "request", "retry", "retry-delay", "retry-max-time", "speed-limit", "speed-time", "stderr",
    "time-cond", "tls-max", "tls13-ciphers", "upload-file", "url-query", "user", "user-agent",
    "write-out",
];

const SHORT_FLAGS: &str = "#012346aBfgGiIjJklMnNOqRsSvZ";
const SHORT_VALUES: &str = "AbcCdDeEFmorTuwXyYz";

/// What one curl call will do, as far as its arguments say.
#[derive(Default)]
struct Request {
    addresses: Vec<Address>,
    /// Lower-case names of the headers the call already sets.
    headers: Vec<String>,
    follows_redirects: bool,
}

impl Request {
    /// `None` when any argument isn't understood.
    fn parse(args: &[Word]) -> Option<Self> {
        let mut req = Self::default();
        let mut args = args.iter();
        while let Some(w) = args.next() {
            if w.splits {
                return None;
            }
            let Some(opt) = w.text.strip_prefix('-') else {
                req.addresses.push(Address::url(&w.text)?);
                continue;
            };
            if w.globs {
                return None;
            }
            if let Some(long) = opt.strip_prefix('-') {
                match long {
                    "location" => req.follows_redirects = true,
                    "url" => req.addresses.push(Address::url(value(args.next())?)?),
                    "header" => req.header(value(args.next())?)?,
                    _ if FLAGS.contains(&long) => {}
                    _ if VALUES.contains(&long) => {
                        value(args.next())?;
                    }
                    _ => return None,
                }
                continue;
            }
            if opt.is_empty() {
                return None;
            }
            // `-sSLo file`, `-XPOST`: flags, then at most one with a value.
            let mut letters = opt.chars();
            while let Some(c) = letters.next() {
                if c == 'L' {
                    req.follows_redirects = true;
                } else if c == 'H' || SHORT_VALUES.contains(c) {
                    let attached = letters.as_str();
                    let v = if attached.is_empty() {
                        value(args.next())?
                    } else {
                        attached
                    };
                    if c == 'H' {
                        req.header(v)?;
                    }
                    break;
                } else if !SHORT_FLAGS.contains(c) {
                    return None;
                }
            }
        }
        (!req.addresses.is_empty()).then_some(req)
    }

    /// A `Host:` header can make a shared server hand the request to another
    /// site, so that one, or a header whose name isn't visible, is refused.
    fn header(&mut self, h: &str) -> Option<()> {
        let name = h[..h.find([':', ';'])?].trim().to_ascii_lowercase();
        if name == "host"
            || name.starts_with('@')
            || name.contains(DYNAMIC)
            || h.contains(['\n', '\r'])
        {
            return None;
        }
        self.headers.push(name);
        Some(())
    }

    fn may_carry(&self, rule: &Rule) -> bool {
        let header = rule.header.to_ascii_lowercase();
        // After a redirect to another host curl drops these two headers and
        // sends every other one along.
        let dropped_by_curl = matches!(header.as_str(), "authorization" | "cookie");
        !self.headers.contains(&header)
            && (dropped_by_curl || !self.follows_redirects)
            && Address::authority(&rule.host).is_some_and(|host| {
                self.addresses
                    .iter()
                    .all(|a| a.host == host.host && (host.port.is_none() || a.port == host.port))
            })
    }
}

/// An option's value: one word, whatever the shell makes of it.
fn value(w: Option<&Word>) -> Option<&str> {
    w.filter(|w| !w.splits && !w.globs).map(|w| w.text.as_str())
}

/// Where a URL, or a config entry, points.
#[derive(Debug, PartialEq)]
struct Address {
    host: String,
    port: Option<u16>,
}

impl Address {
    fn url(url: &str) -> Option<Self> {
        let (default_port, rest) = match url.split_once("://") {
            Some((s, rest)) if s.eq_ignore_ascii_case("https") => (443, rest),
            Some((s, rest)) if s.eq_ignore_ascii_case("http") => (80, rest),
            // `api.example.com/?next=https://…` has no scheme of its own.
            Some((s, _)) if !s.contains(['/', '?', '#']) => return None,
            _ => (80, url),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let mut a = Self::authority(&rest[..end])?;
        a.port.get_or_insert(default_port);
        Some(a)
    }

    /// `host`, `host:port` or `[v6]:port` in plain characters only. That
    /// leaves out `user@host`, `%2e`, `\` and wildcards, where two readers of
    /// one address can disagree on the host.
    fn authority(s: &str) -> Option<Self> {
        let (host, port) = if s.starts_with('[') {
            let close = s.find(']')?;
            let inner = &s[1..close];
            if inner.is_empty()
                || !inner
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || ":.".contains(c))
            {
                return None;
            }
            match &s[close + 1..] {
                "" => (inner, None),
                p => (inner, Some(p.strip_prefix(':')?)),
            }
        } else {
            let (host, port) = match s.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (s, None),
            };
            let host = host.strip_suffix('.').unwrap_or(host);
            if host.is_empty()
                || !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            {
                return None;
            }
            (host, port)
        };
        let port = match port {
            Some(p) if p.chars().all(|c| c.is_ascii_digit()) => Some(p.parse().ok()?),
            Some(_) => return None,
            None => None,
        };
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "made-up-key-123";

    fn rule(host: &str, header: &str) -> Rule {
        Rule {
            host: host.into(),
            header: header.into(),
            prefix: String::new(),
            value: KEY.into(),
        }
    }

    fn run(cmd: &str) -> Option<String> {
        inject(cmd, &[rule("api.example.com", "Authorization")])
    }

    #[track_caller]
    fn refused(cmds: &[&str]) {
        for cmd in cmds {
            assert_eq!(run(cmd), None, "key added to: {cmd}");
        }
    }

    /// Each command gets the key exactly once, right after its `curl`.
    #[track_caller]
    fn carried(cmds: &[&str]) {
        for cmd in cmds {
            let out = run(cmd).unwrap_or_else(|| panic!("no key added to: {cmd}"));
            let header = format!("curl -H 'Authorization: {KEY}'");
            assert_eq!(out.matches(KEY).count(), 1, "{out}");
            assert_eq!(out.replacen(&header, "curl", 1), *cmd);
        }
    }

    #[test]
    fn only_the_exact_host() {
        refused(&[
            "curl https://api.example.com.evil.test/",
            "curl https://evilapi.example.com/",
            "curl https://sub.api.example.com/",
            "curl https://evil.test/api.example.com",
            "curl https://evil.test/?u=https://api.example.com/",
            "curl 'https://evil.test#https://api.example.com/'",
            "curl https://api.example.com@evil.test/",
            "curl https://api.example.com:x@evil.test/",
            r"curl 'https://api.example.com\@evil.test/'",
            r"curl 'https://evil.test\.api.example.com/'",
            "curl https://api.example.com%2eevil.test/",
            "curl https:///evil.test/api.example.com",
            "curl ftp://api.example.com/",
            "curl -d api.example.com https://evil.test/",
            "curl -e https://api.example.com/ https://evil.test/",
            "curl -o api.example.com https://evil.test/",
        ]);
        carried(&[
            "curl https://api.example.com/v1",
            "curl https://API.Example.com./v1",
            "curl https://api.example.com:8443/v1",
            "curl api.example.com/?next=https://evil.test/",
            "curl https://api.example.com?a=b",
            "curl --url https://api.example.com/v1",
        ]);
    }

    #[test]
    fn every_address_has_to_match() {
        refused(&[
            "curl https://api.example.com https://evil.test",
            "curl https://evil.test https://api.example.com",
            "curl https://api.example.com --url https://evil.test",
            "curl https://api.example.com --next https://evil.test",
            "curl https://api.example.com -: https://evil.test",
            "curl https://api.example.com \\\n  https://evil.test",
            "curl -so /dev/null https://api.example.com https://evil.test",
            "curl https://api.example.com > out https://evil.test",
        ]);
        carried(&["curl https://api.example.com/a https://api.example.com/b"]);
    }

    #[test]
    fn options_that_reroute_get_no_key() {
        for opt in [
            "-x http://evil.test",
            "-xhttp://evil.test",
            "-sx http://evil.test",
            "--proxy http://evil.test",
            "--preproxy socks5://evil.test",
            "--socks5-hostname evil.test",
            "--connect-to ::evil.test:443",
            "--resolve api.example.com:443:192.0.2.1",
            "--unix-socket /tmp/s",
            "--doh-url https://evil.test",
            "-K evil.cfg",
            "--config evil.cfg",
            "--location-trusted",
            "--libcurl out.c",
            "--trace-ascii out.txt",
            "-H 'Host: evil.test'",
            "-H 'host : evil.test'",
            "-HHost:evil.test",
            "-H @headers.txt",
            "-H \"$EXTRA\"",
            "--not-an-option-yet",
        ] {
            refused(&[&format!("curl {opt} http://api.example.com/")]);
        }
        refused(&[
            "https_proxy=http://evil.test curl http://api.example.com/",
            "export HTTP_PROXY=http://evil.test; curl http://api.example.com/",
            "echo 'proxy=evil.test' > ~/.curlrc; curl http://api.example.com/",
        ]);
    }

    #[test]
    fn redirects_only_with_headers_curl_drops() {
        for cmd in [
            "curl -L http://h.test/",
            "curl -sSL http://h.test/",
            "curl --location http://h.test/",
        ] {
            assert_eq!(inject(cmd, &[rule("h.test", "X-Api-Key")]), None, "{cmd}");
            assert!(inject(cmd, &[rule("h.test", "authorization")]).is_some());
        }
        assert!(inject("curl http://h.test/", &[rule("h.test", "X-Api-Key")]).is_some());
    }

    #[test]
    fn what_the_shell_fills_in_cannot_add_an_address() {
        refused(&[
            "curl $ARGS https://api.example.com/",
            "curl https://api.example.com/$ID",
            "curl https://api.example.com/`id`",
            "curl \"$URL\" https://api.example.com/",
            "curl \"https://api.example.com$SUFFIX/\"",
            "curl \"${ARGS[@]}\" https://api.example.com/",
            "curl \"$@\" https://api.example.com/",
            "curl -o {a,https://evil.test} https://api.example.com/",
            "curl -d * https://api.example.com/",
            "curl -s$X https://api.example.com/",
            "curl $'https://api.example.com/'",
        ]);
        carried(&[
            "curl \"https://api.example.com/users/$ID?x=${Y}\"",
            "curl -d \"$BODY\" https://api.example.com/",
            "curl -d \"$(cat body.json)\" https://api.example.com/",
            "curl -w %{http_code} https://api.example.com/x?a=b",
            "curl https://api.example.com/{a,b}",
        ]);
    }

    #[test]
    fn text_that_is_not_run_gets_no_key() {
        refused(&[
            "cat > notes.md <<EOF\ncurl https://api.example.com/\nEOF",
            "cat > notes.md <<-'EOF'\n\tcurl https://api.example.com/\n\tEOF\n",
            "git commit -m 'docs; curl https://api.example.com/'",
            "git commit -m \"docs\ncurl https://api.example.com/\"",
            "echo hi # ; curl https://api.example.com/",
            "echo curl https://api.example.com/",
            "echo 'unfinished; curl https://api.example.com/",
        ]);
        carried(&["cat <<EOF\nit's\nEOF\ncurl https://api.example.com/"]);
    }

    #[test]
    fn everyday_calls_still_get_the_key() {
        carried(&[
            "curl -sS -X POST -H 'Content-Type: application/json' -d '{\"a\":\"b;c|d\"}' https://api.example.com/v1",
            "curl -fsSLo out.json https://api.example.com/v1 2>/dev/null | jq .",
            "curl \\\n  -H \"Accept: application/json\" \\\n  https://api.example.com/v1",
            "cd /tmp && curl https://api.example.com/v1 > out.json 2>&1",
            "x=$(curl -s https://api.example.com/v1)",
            "echo \"got $(curl -s https://api.example.com/v1)\"",
            "(curl https://api.example.com/v1)",
            "sudo /usr/bin/curl https://api.example.com/v1",
            "A=1 env B=2 curl https://api.example.com/v1 &",
            "curl -s https://api.example.com/v1 &> log",
            "curl -d @- https://api.example.com/v1 <<EOF\n{\"a\": \"it's\"}\nEOF",
        ]);
        let two = run("curl https://api.example.com/; curl https://evil.test/").unwrap();
        assert!(two.ends_with("curl https://evil.test/"), "{two}");
    }

    #[test]
    fn config_hosts() {
        let hit = |host: &str, cmd: &str| inject(cmd, &[rule(host, "X")]).is_some();
        assert!(hit("localhost:8080", "curl localhost:8080/x"));
        assert!(!hit("localhost:8080", "curl localhost:9090/x"));
        assert!(!hit("localhost:80", "curl localhost:8080/x"));
        assert!(hit("h.test:443", "curl https://h.test/x"));
        assert!(hit("H.Test", "curl https://h.test/x"));
        assert!(hit("[::1]", "curl 'http://[::1]:8080/x'"));
        assert!(!hit("test", "curl https://h.test/x"));
        assert!(is_valid_host("h.test") && is_valid_host("h.test:8080"));
        for bad in ["", "https://h.test", "h.test/v1", "*.h.test", "h.test:x"] {
            assert!(!is_valid_host(bad), "{bad}");
        }
    }

    #[test]
    fn odd_input_never_panics() {
        for cmd in [
            "", "\\", "$", "$(", "${", "`", "<<", "curl", "curl -", "curl -H", "curl →", ")",
            "a\0b",
        ] {
            run(cmd);
            run(&format!("curl api.example.com → {cmd}"));
        }
        refused(&[&format!("{}curl api.example.com", "(".repeat(100_000))]);
    }
}
