package mailserv

import "strings"

// smtp speaks enough ESMTP for login and relay attempts: EHLO, STARTTLS,
// AUTH PLAIN/LOGIN (always 535), MAIL/RCPT (recorded, relay always denied).
func (ss *session) smtp() {
	if !ss.write("220 " + ss.hostname() + " ESMTP\r\n") {
		return
	}
	for n := 0; n < maxCommands && ss.auths < maxAuth; n++ {
		line, err := ss.readLine()
		if err != nil {
			return
		}
		cmd, rest := verb(line)
		switch cmd {
		case "":
			continue
		case "EHLO":
			ext := "250-" + ss.hostname() + "\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n"
			if ss.s.StartTLS != nil && !ss.tls {
				ext += "250-STARTTLS\r\n"
			}
			ext += "250-AUTH PLAIN LOGIN\r\n250-AUTH=PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250 8BITMIME\r\n"
			if !ss.write(ext) {
				return
			}
		case "HELO":
			ss.write("250 " + ss.hostname() + "\r\n")
		case "STARTTLS":
			if ss.s.StartTLS == nil || ss.tls {
				ss.write("454 4.7.0 TLS not available\r\n")
				continue
			}
			if !ss.write("220 2.0.0 Ready to start TLS\r\n") || !ss.upgrade(ss.s.StartTLS) {
				return
			}
		case "AUTH":
			if !ss.smtpAuth(rest) {
				return
			}
		case "MAIL":
			ss.mailFrom = clean(addrArg(rest))
			ss.write("250 2.1.0 Ok\r\n")
		case "RCPT":
			to := clean(addrArg(rest))
			if len(ss.rcptTo) < 10 && to != "" {
				ss.rcptTo = append(ss.rcptTo, to)
			}
			ss.write("554 5.7.1 <" + to + ">: Relay access denied\r\n")
		case "DATA":
			ss.write("554 5.5.1 Error: no valid recipients\r\n")
		case "RSET", "NOOP":
			ss.write("250 2.0.0 Ok\r\n")
		case "VRFY":
			ss.write("252 2.0.0 Send some mail, I'll try my best\r\n")
		case "QUIT":
			ss.write("221 2.0.0 Bye\r\n")
			return
		default:
			ss.write("502 5.5.2 Error: command not recognized\r\n")
		}
	}
	ss.write("421 4.7.0 Too many errors\r\n")
}

// smtpAuth handles AUTH PLAIN / AUTH LOGIN; false ends the session.
func (ss *session) smtpAuth(rest string) bool {
	mech, initial, _ := strings.Cut(rest, " ")
	mech = strings.ToUpper(mech)
	ask := func(prompt string) (string, bool) {
		if !ss.write("334 " + prompt + "\r\n") {
			return "", false
		}
		line, err := ss.readLine()
		if err != nil || line == "*" {
			return "", false
		}
		return line, true
	}
	var user, pass string
	switch mech {
	case "PLAIN":
		if initial == "" || initial == "=" {
			var ok bool
			if initial, ok = ask(""); !ok {
				return ss.write("501 5.7.0 Authentication aborted\r\n")
			}
		}
		var ok bool
		if user, pass, ok = saslPlain(initial); !ok {
			return ss.write("501 5.5.2 Cannot decode response\r\n")
		}
	case "LOGIN":
		if initial == "" {
			line, ok := ask("VXNlcm5hbWU6")
			if !ok {
				return ss.write("501 5.7.0 Authentication aborted\r\n")
			}
			initial = line
		}
		u, ok := decode64(initial)
		if !ok {
			return ss.write("501 5.5.2 Cannot decode response\r\n")
		}
		line, ok := ask("UGFzc3dvcmQ6")
		if !ok {
			return ss.write("501 5.7.0 Authentication aborted\r\n")
		}
		p, ok := decode64(line)
		if !ok {
			return ss.write("501 5.5.2 Cannot decode response\r\n")
		}
		user, pass = u, p
	default:
		return ss.write("504 5.5.4 Unrecognized authentication type\r\n")
	}
	ss.report(user, pass, mech)
	return ss.write("535 5.7.8 Error: authentication failed: authentication failure\r\n")
}

// addrArg pulls the address out of "FROM:<a@b> SIZE=1" / "TO:<a@b>".
func addrArg(rest string) string {
	_, v, ok := strings.Cut(rest, ":")
	if !ok {
		return ""
	}
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '>'); strings.HasPrefix(v, "<") && i > 0 {
		return v[1:i]
	}
	if f := strings.Fields(v); len(f) > 0 {
		return f[0]
	}
	return ""
}
