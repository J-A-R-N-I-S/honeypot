package mailserv

import "strings"

// pop3 speaks enough POP3 for logins: CAPA, STLS, USER/PASS and
// AUTH PLAIN/LOGIN (always -ERR), QUIT.
func (ss *session) pop3() {
	if !ss.write("+OK POP3 server ready.\r\n") {
		return
	}
	user := ""
	for n := 0; n < maxCommands && ss.auths < maxAuth; n++ {
		line, err := ss.readLine()
		if err != nil {
			return
		}
		cmd, rest := verb(line)
		switch cmd {
		case "":
			continue
		case "CAPA":
			caps := "+OK\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN LOGIN\r\n"
			if ss.s.StartTLS != nil && !ss.tls {
				caps += "STLS\r\n"
			}
			ss.write(caps + ".\r\n")
		case "STLS":
			if ss.s.StartTLS == nil || ss.tls {
				ss.write("-ERR TLS not available.\r\n")
				continue
			}
			if !ss.write("+OK Begin TLS negotiation now.\r\n") || !ss.upgrade(ss.s.StartTLS) {
				return
			}
		case "USER":
			user = rest
			ss.write("+OK\r\n")
		case "PASS":
			ss.report(user, rest, "USER")
			user = ""
			ss.write("-ERR [AUTH] Authentication failed.\r\n")
		case "AUTH":
			if !ss.pop3Auth(rest) {
				return
			}
		case "APOP":
			name, _, _ := strings.Cut(rest, " ")
			ss.report(name, "", "APOP")
			ss.write("-ERR [AUTH] Authentication failed.\r\n")
		case "QUIT":
			ss.write("+OK Logging out.\r\n")
			return
		default:
			ss.write("-ERR Unknown command.\r\n")
		}
	}
	ss.write("-ERR Too many bad commands.\r\n")
}

// pop3Auth handles AUTH PLAIN / LOGIN; false ends the session.
func (ss *session) pop3Auth(rest string) bool {
	mech, initial, _ := strings.Cut(rest, " ")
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
	var user, pass string
	switch mech {
	case "":
		return ss.write("+OK\r\nPLAIN\r\nLOGIN\r\n.\r\n")
	case "PLAIN":
		if initial == "" || initial == "=" {
			line, ok := ask("")
			if !ok {
				return ss.write("-ERR Authentication aborted.\r\n")
			}
			initial = line
		}
		u, p, ok := saslPlain(initial)
		if !ok {
			return ss.write("-ERR Invalid base64 data.\r\n")
		}
		user, pass = u, p
	case "LOGIN":
		if initial == "" {
			line, ok := ask("VXNlcm5hbWU6")
			if !ok {
				return ss.write("-ERR Authentication aborted.\r\n")
			}
			initial = line
		}
		u, ok := decode64(initial)
		if !ok {
			return ss.write("-ERR Invalid base64 data.\r\n")
		}
		line, ok := ask("UGFzc3dvcmQ6")
		if !ok {
			return ss.write("-ERR Authentication aborted.\r\n")
		}
		p, ok := decode64(line)
		if !ok {
			return ss.write("-ERR Invalid base64 data.\r\n")
		}
		user, pass = u, p
	default:
		return ss.write("-ERR Unsupported authentication mechanism.\r\n")
	}
	ss.report(user, pass, mech)
	return ss.write("-ERR [AUTH] Authentication failed.\r\n")
}
