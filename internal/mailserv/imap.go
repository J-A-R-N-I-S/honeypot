package mailserv

import (
	"strconv"
	"strings"
)

func (ss *session) imapCaps() string {
	caps := "IMAP4rev1 SASL-IR LITERAL+ ID ENABLE IDLE"
	if ss.s.StartTLS != nil && !ss.tls {
		caps += " STARTTLS"
	}
	return caps + " AUTH=PLAIN AUTH=LOGIN"
}

// imap speaks enough IMAP4rev1 for logins: CAPABILITY, STARTTLS, LOGIN,
// AUTHENTICATE PLAIN/LOGIN (always NO), LOGOUT.
func (ss *session) imap() {
	if !ss.write("* OK [CAPABILITY " + ss.imapCaps() + "] IMAP server ready.\r\n") {
		return
	}
	for n := 0; n < maxCommands && ss.auths < maxAuth; n++ {
		line, err := ss.readLine()
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if tag == "" {
			continue
		}
		cmd, args := verb(rest)
		switch cmd {
		case "CAPABILITY":
			ss.write("* CAPABILITY " + ss.imapCaps() + "\r\n" + tag + " OK Capability completed.\r\n")
		case "NOOP", "ID", "ENABLE":
			ss.write(tag + " OK " + strings.ToLower(cmd) + " completed.\r\n")
		case "LOGOUT":
			ss.write("* BYE Logging out\r\n" + tag + " OK Logout completed.\r\n")
			return
		case "STARTTLS":
			if ss.s.StartTLS == nil || ss.tls {
				ss.write(tag + " BAD TLS not available.\r\n")
				continue
			}
			if !ss.write(tag+" OK Begin TLS negotiation now.\r\n") || !ss.upgrade(ss.s.StartTLS) {
				return
			}
		case "LOGIN":
			strs, ok := ss.imapStrings(args, 2)
			if !ok {
				if !ss.write(tag + " BAD Error in IMAP command received by server.\r\n") {
					return
				}
				continue
			}
			ss.report(strs[0], strs[1], "LOGIN")
			ss.write(tag + " NO [AUTHENTICATIONFAILED] Authentication failed.\r\n")
		case "AUTHENTICATE":
			if !ss.imapAuth(tag, args) {
				return
			}
		case "SELECT", "EXAMINE", "LIST", "LSUB", "STATUS", "FETCH":
			ss.write(tag + " NO Not authenticated.\r\n")
		default:
			ss.write(tag + " BAD Error in IMAP command received by server.\r\n")
		}
	}
	ss.write("* BYE Too many invalid IMAP commands.\r\n")
}

// imapAuth handles AUTHENTICATE PLAIN / LOGIN (with SASL-IR); false ends the session.
func (ss *session) imapAuth(tag, args string) bool {
	mech, initial, _ := strings.Cut(args, " ")
	mech = strings.ToUpper(mech)
	ask := func(prompt string) (string, bool) {
		if !ss.write("+ " + prompt + "\r\n") {
			return "", false
		}
		line, err := ss.readLine()
		if err != nil || line == "*" {
			return "", false
		}
		return line, true
	}
	fail := tag + " NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"
	var user, pass string
	switch mech {
	case "PLAIN":
		if initial == "" || initial == "=" {
			line, ok := ask("")
			if !ok {
				return ss.write(tag + " BAD Authentication aborted.\r\n")
			}
			initial = line
		}
		u, p, ok := saslPlain(initial)
		if !ok {
			return ss.write(tag + " BAD Invalid base64 data.\r\n")
		}
		user, pass = u, p
	case "LOGIN":
		if initial == "" {
			line, ok := ask("VXNlcm5hbWU6")
			if !ok {
				return ss.write(tag + " BAD Authentication aborted.\r\n")
			}
			initial = line
		}
		u, ok := decode64(initial)
		if !ok {
			return ss.write(tag + " BAD Invalid base64 data.\r\n")
		}
		line, ok := ask("UGFzc3dvcmQ6")
		if !ok {
			return ss.write(tag + " BAD Authentication aborted.\r\n")
		}
		p, ok := decode64(line)
		if !ok {
			return ss.write(tag + " BAD Invalid base64 data.\r\n")
		}
		user, pass = u, p
	default:
		return ss.write(tag + " NO Unsupported authentication mechanism.\r\n")
	}
	ss.report(user, pass, mech)
	return ss.write(fail)
}

// imapStrings parses want IMAP strings (atom, "quoted" or {n} / {n+}
// literal). A synchronizing literal gets the "+" continuation first.
func (ss *session) imapStrings(s string, want int) ([]string, bool) {
	var out []string
	for len(out) < want {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return nil, false
		}
		switch s[0] {
		case '"':
			var b strings.Builder
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, false
			}
			out = append(out, b.String())
			s = s[i+1:]
		case '{':
			end := strings.IndexByte(s, '}')
			if end < 0 || end != len(s)-1 {
				return nil, false
			}
			spec := s[1:end]
			sync := !strings.HasSuffix(spec, "+")
			n, err := strconv.Atoi(strings.TrimSuffix(spec, "+"))
			if err != nil || n < 0 || n > 1024 {
				return nil, false
			}
			if sync && !ss.write("+ OK\r\n") {
				return nil, false
			}
			lit, err := ss.readN(n)
			if err != nil {
				return nil, false
			}
			out = append(out, lit)
			if s, err = ss.readLine(); err != nil {
				return nil, false
			}
		default:
			end := strings.IndexByte(s, ' ')
			if end < 0 {
				end = len(s)
			}
			out = append(out, s[:end])
			s = s[end:]
		}
	}
	return out, true
}
